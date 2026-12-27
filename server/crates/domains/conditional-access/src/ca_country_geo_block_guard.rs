//! Serialize administrative evaluations for one tenant policy generation.
//! The host resolves the named location and the authenticated connection
//! independently, supplies trusted Unix seconds and owns durable audit.
//! Restore the floor, clock, terminal state and unexpired replay history
//! together after a restart or require a new generation. Never log inputs.
//! Only successful evaluation admits the event. Return uniform denials.
#![forbid(unsafe_code)]

pub use crate::ca_risky_country_block_guard::{
    Binding, Denial, NetworkTags, MAX_AGE_SECS, MAX_REPLAYS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Active server record. Changing the location requires a new generation.
#[derive(Clone, Copy)]
pub struct NamedLocation<'a> {
    pub tenant_id: i64,
    pub id: i64,
    pub countries: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allowed: NamedLocation<'a>,
    pub blocked: &'a [&'a str],
    /// Also exclude independently verified non-anonymous proxies.
    pub require_direct: bool,
    pub max_age_secs: i64,
    pub max_replays: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
}

/// Independent lifecycle signals remain authoritative during policy outages.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub state: State,
    pub policy: Option<Policy<'a>>,
}

/// Trusted ingress verdict. Direct requires no proxy headers. A verified
/// chain must account for every hop and header, including repeated fields.
/// Never classify a client assertion as verified.
#[derive(Clone, Copy)]
pub enum Forwarding {
    Direct,
    VerifiedProxy,
    Anonymous,
    Unverified,
}

/// One immutable server observation. Bind the unique event digest to the
/// authenticated subject, policy, connection and observation time. Pass
/// every GeoIP result, never a selected candidate or client country header.
/// Missing network classification always fails closed.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub event_sha256: [u8; 32],
    pub observed_at: i64,
    pub countries: &'a [&'a str],
    pub forwarding: Forwarding,
    pub tags: Option<NetworkTags>,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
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

#[derive(Clone, Copy)]
struct Authority<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::POLICY_WRITE;
        // Require the same tenant role to provide reach and policy write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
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

// Assigned ISO 3166-1 alpha-2 codes in byte order. Reserved, user-assigned
// and withdrawn codes are not geolocation evidence.
const COUNTRIES: [&str; 249] = [
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

fn country_index(code: &str) -> Option<usize> {
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    COUNTRIES.binary_search(&code).ok()
}

type CountrySet = [bool; COUNTRIES.len()];

fn countries(codes: &[&str]) -> Result<CountrySet, Denial> {
    if codes.len() > COUNTRIES.len() {
        return Err(Denial::InvalidPolicy);
    }
    let mut set = [false; COUNTRIES.len()];
    for code in codes {
        let entry = country_index(code)
            .and_then(|i| set.get_mut(i))
            .ok_or(Denial::InvalidPolicy)?;
        if *entry {
            return Err(Denial::InvalidPolicy);
        }
        *entry = true;
    }
    Ok(set)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    location_id: i64,
    allowed: CountrySet,
    require_direct: bool,
    max_age_secs: i64,
    max_replays: usize,
}

impl Floor {
    fn compile(binding: Binding, policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if policy.binding != binding
            || policy.allowed.tenant_id != binding.tenant_id
            || policy.allowed.id <= 0
            || held.is_some_and(|old| old.location_id != policy.allowed.id)
            || !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(1..=MAX_REPLAYS).contains(&policy.max_replays)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut next = Self {
            location_id: policy.allowed.id,
            allowed: countries(policy.allowed.countries)?,
            require_direct: policy.require_direct,
            max_age_secs: policy.max_age_secs,
            max_replays: policy.max_replays,
        };
        // Intersect effective sets so removing an explicit block cannot
        // reintroduce a country, even when the source allowlist expands.
        for (allow, block) in next.allowed.iter_mut().zip(countries(policy.blocked)?) {
            *allow &= !block;
        }
        if let Some(old) = held {
            for (allow, previous) in next.allowed.iter_mut().zip(old.allowed) {
                *allow &= previous;
            }
            next.require_direct |= old.require_direct;
            next.max_age_secs = next.max_age_secs.min(old.max_age_secs);
            next.max_replays = next.max_replays.min(old.max_replays);
        }
        if !next.allowed.contains(&true) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }

    fn admits(&self, request: &Request<'_>) -> bool {
        let [country] = request.countries else {
            return false;
        };
        let Some(tags) = request.tags else {
            return false;
        };
        let trusted = match request.forwarding {
            Forwarding::Direct => true,
            Forwarding::VerifiedProxy => !self.require_direct,
            Forwarding::Anonymous | Forwarding::Unverified => false,
        };
        trusted
            && !tags.anonymous_proxy
            && !tags.vpn
            && !tags.tor
            && country_index(country)
                .and_then(|i| self.allowed.get(i))
                .copied()
                .unwrap_or(false)
    }
}

struct Seen {
    key: CtOutput<Sha256>,
    observed_at: i64,
}

pub struct CaCountryGeoBlockGuard {
    binding: Binding,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    seen: Vec<Seen>,
}

impl CaCountryGeoBlockGuard {
    /// Pin the independently approved policy before serving this generation.
    pub fn new(binding: Binding, ceiling: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.policy_id <= 0
            || binding.generation == Generation(0)
            || binding != ceiling.binding
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            held_floor: Floor::compile(binding, ceiling, None)?,
            terminal: None,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless lifecycle delivery only. Keep the strongest stop observed
    /// so far. A successful observation grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        use Denial::*;
        for (present, reason) in [
            (live.legal_hold, LegalHold),
            (live.immutable, Immutable),
            (live.locked, Locked),
            (live.compromised, Compromised),
            (live.revoked, Revoked),
            (live.disabled, Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Both sealed principals must belong to the same direct admin session.
    /// Its generation is independent of the target policy generation.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Authority::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Unknown => return Err(Denial::Forbidden),
            State::Quarantined => return Err(Denial::Quarantined),
        }

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = Floor::compile(self.binding, policy, Some(&self.held_floor))?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.max_age_secs)
            .ok_or(Denial::InvalidClock)?;

        // Authoritative restrictions survive a denied event. Expiry is
        // exclusive and tied to the immutable observation, never a retry.
        self.held_floor = floor;
        self.last_now = now;
        self.seen.retain(|event| event.observed_at > cutoff);

        let key = CtOutput::<Sha256>::new(request.event_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || !(0..=now).contains(&request.observed_at)
            || request.observed_at <= cutoff
        {
            return Err(Denial::InvalidEvidence);
        }
        if !floor.admits(&request) {
            return Err(Denial::Blocked);
        }
        if self.seen.iter().any(|event| event.key == key) {
            return Err(Denial::Replay);
        }
        if self.seen.len() >= floor.max_replays {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(Seen {
            key,
            observed_at: request.observed_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 3,
        policy_id: 8,
        generation: Generation(12),
    };
    const LOCATION: NamedLocation<'static> = NamedLocation {
        tenant_id: BINDING.tenant_id,
        id: 5,
        countries: &["CA", "DE", "JP", "NZ"],
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        allowed: LOCATION,
        blocked: &["NZ"],
        require_direct: false,
        max_age_secs: 60,
        max_replays: 3,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        state: State::Active,
        policy: Some(POLICY),
    };
    const CLEAN: NetworkTags = NetworkTags {
        vpn: false,
        tor: false,
        anonymous_proxy: false,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        event_sha256: [1; 32],
        observed_at: 0,
        countries: &["CA"],
        forwarding: Forwarding::Direct,
        tags: Some(CLEAN),
    };

    fn guard() -> CaCountryGeoBlockGuard {
        CaCountryGeoBlockGuard::new(BINDING, POLICY).unwrap()
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn binding_and_location_are_pinned() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                CaCountryGeoBlockGuard::new(binding, Policy { binding, ..POLICY }),
                Err(BindingMismatch)
            ));
        }
        let mut g = guard();
        for allowed in [
            NamedLocation {
                tenant_id: 4,
                ..LOCATION
            },
            NamedLocation { id: 0, ..LOCATION },
            NamedLocation { id: 6, ..LOCATION },
        ] {
            let live = Live {
                policy: Some(Policy { allowed, ..POLICY }),
                ..LIVE
            };
            assert_eq!(g.check(live, REQUEST, 5, authorized), Err(InvalidPolicy));
        }
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
    }

    #[test]
    fn only_one_tenant_security_role_with_a_matching_direct_session() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
        let all = security.into_iter().map(str::to_owned).collect();
        let classes = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let id = ActorId::new(7).unwrap();
        let session = (id, Generation(2));
        let tenant = BINDING.tenant_id;
        let a = Authority {
            user: session,
            admin: session,
            domain: Some(tenant),
            direct: true,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &all,
        };
        assert_eq!(a.authorize(tenant), Ok(()));
        let zero = (id, Generation(0));
        for bad in [
            Authority {
                user: zero,
                admin: zero,
                ..a
            },
            Authority {
                admin: (id, BINDING.generation),
                ..a
            },
            Authority {
                user: (ActorId::new(8).unwrap(), session.1),
                ..a
            },
            Authority { domain: None, ..a },
            Authority {
                domain: Some(4),
                ..a
            },
            Authority { direct: false, ..a },
            Authority {
                admin_scope: None,
                ..a
            },
            Authority {
                admin_scope: Some(4),
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 2, ..a },
            Authority {
                unconfined: false,
                ..a
            },
            Authority { global: true, ..a },
            Authority { classes: None, ..a },
            Authority {
                classes: Some(&mixed),
                ..a
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["access.policy_read".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "audit.read".into()]),
            BTreeSet::from(["access.policy_write".into(), "unknown".into()]),
        ] {
            assert_eq!(
                Authority {
                    permissions: &permissions,
                    ..a
                }
                .authorize(tenant),
                Err(Forbidden)
            );
        }
        let write = BTreeSet::from(["access.policy_write".into()]);
        assert_eq!(
            guard().check(LIVE, REQUEST, 0, |tenant| {
                Authority {
                    permissions: &write,
                    ..a
                }
                .authorize(tenant)
            }),
            Ok(())
        );
    }

    #[test]
    fn foreign_requests_cannot_set_or_probe_latches() {
        let stop = Live {
            revoked: true,
            policy: None,
            ..LIVE
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                policy_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(13),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            for live in [stop, quarantine] {
                assert_eq!(
                    g.check(live, foreign, 0, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    g.check(Live { binding, ..live }, REQUEST, 0, |_| unreachable!()),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.check(stop, REQUEST, -1, |_| unreachable!()), Err(Revoked));
            assert_eq!(
                g.check(LIVE, foreign, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.observe(Live {
                    binding,
                    legal_hold: true,
                    ..LIVE
                }),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn clockless_stops_upgrade_even_during_outages() {
        let mut g = guard();
        let disabled = Live {
            disabled: true,
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (disabled, Disabled),
            (
                Live {
                    revoked: true,
                    ..disabled
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..disabled
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..disabled
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..disabled
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..disabled
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(live), Err(reason));
            assert_eq!(g.observe(disabled), Err(reason));
            assert_eq!(
                g.check(LIVE, REQUEST, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_and_evidence() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let unknown = Live {
            state: State::Unknown,
            ..LIVE
        };
        let oversized = ["DE"; 250];
        let bad = Policy {
            blocked: &oversized,
            ..POLICY
        };
        for live in [
            LIVE,
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                policy: Some(bad),
                ..LIVE
            },
        ] {
            let request = Request {
                countries: &oversized,
                ..REQUEST
            };
            assert_eq!(
                g.check(live, request, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(
            g.check(quarantine, REQUEST, -1, authorized),
            Err(Quarantined)
        );
        assert_eq!(g.check(unknown, REQUEST, 0, authorized), Err(Forbidden));
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
    }

    #[test]
    fn exactly_one_assigned_canonical_country_required() {
        assert!(COUNTRIES.is_sorted());
        for (i, code) in COUNTRIES.iter().enumerate() {
            assert_eq!(country_index(code), Some(i));
        }
        let mut g = guard();
        for code in [
            "",
            "A",
            "CAN",
            "ca",
            "Ca",
            " CA",
            "CA ",
            "CA,DE",
            "CA\0",
            "ＣＡ",
            "A1",
            "EU",
            "UK",
            "ZZ",
            "AA",
            "XX",
            "XK",
            "SU",
            "-0.0",
            "C\u{c}",
            "C\u{a0}",
            "C\u{115f}",
            "C\u{1160}",
            "C\u{3164}",
            "C\u{ffa0}",
            "C\u{fe00}",
            "C\u{fe0f}",
            "C\u{e0100}",
            "C\u{e01ef}",
        ] {
            assert!(matches!(countries(&[code]), Err(InvalidPolicy)));
            let request = Request {
                countries: &[code],
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, request, 0, authorized), Err(Blocked));
        }
        for countries in [&[][..], &["CA", "CA"], &["CA", "DE"], &["NZ"], &["US"]] {
            assert_eq!(
                g.check(
                    LIVE,
                    Request {
                        countries,
                        ..REQUEST
                    },
                    0,
                    authorized
                ),
                Err(Blocked)
            );
        }
        assert!(g.seen.is_empty());
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
    }

    #[test]
    fn a_permitted_country_never_overrides_anonymity_or_vpn_evidence() {
        let mut g = guard();
        for forwarding in [Forwarding::Anonymous, Forwarding::Unverified] {
            let request = Request {
                forwarding,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, request, 0, authorized), Err(Blocked));
        }
        for tags in [
            None,
            Some(NetworkTags { vpn: true, ..CLEAN }),
            Some(NetworkTags { tor: true, ..CLEAN }),
            Some(NetworkTags {
                anonymous_proxy: true,
                ..CLEAN
            }),
        ] {
            for forwarding in [Forwarding::Direct, Forwarding::VerifiedProxy] {
                let request = Request {
                    tags,
                    forwarding,
                    ..REQUEST
                };
                assert_eq!(g.check(LIVE, request, 0, authorized), Err(Blocked));
            }
        }
        let request = Request {
            forwarding: Forwarding::VerifiedProxy,
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, request, 0, authorized), Ok(()));
    }

    #[test]
    fn stale_looser_snapshot_cannot_undo_any_limit_after_a_denial() {
        let mut g = guard();
        let strict = Policy {
            allowed: NamedLocation {
                countries: &["CA", "DE", "NZ"],
                ..LOCATION
            },
            blocked: &["DE"],
            require_direct: true,
            max_age_secs: 5,
            max_replays: 1,
            ..POLICY
        };
        let proxy = Request {
            forwarding: Forwarding::VerifiedProxy,
            ..REQUEST
        };
        let live = Live {
            policy: Some(strict),
            ..LIVE
        };
        assert_eq!(g.check(live, proxy, 0, authorized), Err(Blocked));
        let stale = Live {
            policy: Some(Policy {
                blocked: &[],
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(g.check(stale, proxy, 0, authorized), Err(Blocked));
        for code in ["DE", "JP", "NZ"] {
            let request = Request {
                countries: &[code],
                ..REQUEST
            };
            assert_eq!(g.check(stale, request, 0, authorized), Err(Blocked));
        }
        assert_eq!(g.check(stale, REQUEST, 4, authorized), Ok(()));
        let second = Request {
            event_sha256: [2; 32],
            observed_at: 4,
            ..REQUEST
        };
        assert_eq!(g.check(stale, second, 4, authorized), Err(Capacity));
        assert_eq!(g.check(stale, REQUEST, 5, authorized), Err(InvalidEvidence));
        assert_eq!(g.check(stale, second, 5, authorized), Ok(()));
    }

    #[test]
    fn disjoint_live_policy_preserves_floor_clock_and_replay_history() {
        let mut g = guard();
        let first = Policy {
            blocked: &["JP"],
            ..POLICY
        };
        assert_eq!(
            g.check(
                Live {
                    policy: Some(first),
                    ..LIVE
                },
                REQUEST,
                2,
                authorized
            ),
            Ok(())
        );
        let held = g.held_floor;
        for codes in [&["JP"][..], &["CA", "JP"]] {
            let disjoint = Policy {
                allowed: NamedLocation {
                    countries: codes,
                    ..LOCATION
                },
                blocked: &["CA"],
                require_direct: true,
                max_age_secs: 1,
                max_replays: 1,
                ..POLICY
            };
            assert!(Floor::compile(BINDING, disjoint, None).is_ok());
            let live = Live {
                policy: Some(disjoint),
                ..LIVE
            };
            assert_eq!(g.check(live, REQUEST, 100, authorized), Err(InvalidPolicy));
            assert!(g.held_floor == held);
            assert_eq!(g.last_now, 2);
            assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Err(Replay));
        }
        let other = Request {
            event_sha256: [2; 32],
            countries: &["DE"],
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, other, 3, authorized), Ok(()));
    }

    #[test]
    fn invalid_policies_and_clocks_do_not_poison_state() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Ok(()));
        let held = g.held_floor;
        let strict = Policy {
            require_direct: true,
            max_age_secs: 1,
            ..POLICY
        };
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let live = Live {
                policy: Some(strict),
                ..LIVE
            };
            assert_eq!(g.check(live, REQUEST, now, authorized), Err(InvalidClock));
        }
        let oversized = ["CA"; 250];
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 9,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                max_age_secs: 0,
                ..strict
            }),
            Some(Policy {
                max_age_secs: i64::MAX,
                ..strict
            }),
            Some(Policy {
                max_replays: 0,
                ..strict
            }),
            Some(Policy {
                max_replays: usize::MAX,
                ..strict
            }),
            Some(Policy {
                blocked: &oversized,
                ..strict
            }),
            Some(Policy {
                blocked: &["NZ", "NZ"],
                ..strict
            }),
            Some(Policy {
                blocked: &["ZZ"],
                ..strict
            }),
            Some(Policy {
                blocked: LOCATION.countries,
                ..strict
            }),
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, REQUEST, 100, authorized),
                Err(InvalidPolicy)
            );
        }
        for countries in [&[][..], &oversized, &["CA", "CA"], &["CA", "XX"]] {
            let allowed = NamedLocation {
                countries,
                ..LOCATION
            };
            let live = Live {
                policy: Some(Policy { allowed, ..strict }),
                ..LIVE
            };
            assert_eq!(g.check(live, REQUEST, 100, authorized), Err(InvalidPolicy));
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 2);
        assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Err(Replay));
    }

    #[test]
    fn replay_is_per_event_and_expires_at_the_observation_deadline() {
        let mut g = guard();
        for request in [
            Request {
                event_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                observed_at: -1,
                ..REQUEST
            },
            Request {
                observed_at: 1,
                ..REQUEST
            },
        ] {
            assert_eq!(g.check(LIVE, request, 0, authorized), Err(InvalidEvidence));
        }
        assert!(g.seen.is_empty());
        let second = Request {
            event_sha256: [2; 32],
            observed_at: 1,
            ..REQUEST
        };
        for request in [REQUEST, second] {
            assert_eq!(g.check(LIVE, request, 2, authorized), Ok(()));
            assert_eq!(g.check(LIVE, request, 2, authorized), Err(Replay));
        }
        let policy = Policy {
            max_age_secs: 3,
            max_replays: 1,
            ..POLICY
        };
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        let fresh = Request {
            event_sha256: [3; 32],
            observed_at: 2,
            ..REQUEST
        };
        assert_eq!(g.check(live, fresh, 2, authorized), Err(Capacity));
        assert_eq!(g.seen.len(), 2);
        assert_eq!(g.check(LIVE, REQUEST, 3, authorized), Err(InvalidEvidence));
        assert_eq!(g.seen.len(), 1);
        assert_eq!(g.check(LIVE, second, 3, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, fresh, 4, authorized), Ok(()));
        assert_eq!(g.seen.len(), 1);
    }
}

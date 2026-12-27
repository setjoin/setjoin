//! Serialize policy updates, sign-ins and lifecycle events for one tenant policy
//! generation. Restore its floor, clock, terminal state and replay history before
//! reuse across restarts or replicas. The host owns durable policy writes and audit.
//! Use server-resolved GeoIP evidence for the authenticated connection. Never
//! log the inputs. Only a successful evaluation passes this gate. Start a new
//! generation if the previous state cannot be recovered.
#![forbid(unsafe_code)]

pub use crate::location_named_range_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_AGE_SECS: i64 = 300;
pub const MAX_REPLAYS: usize = 4096;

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

/// Complete server snapshot. Blocks override allows. At least one assigned
/// country must remain. Relaxing a restriction requires a new generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allow: &'a [&'a str],
    pub block: &'a [&'a str],
    pub ban_anonymous: bool,
    pub max_age_secs: i64,
    pub max_replays: usize,
}

/// Ordered by terminal priority. Supply the strongest matching evidence.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

/// Supply authoritative lifecycle evidence even when the policy is missing.
/// Sign-in callers must resolve the snapshot independently of the request.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
}

/// A confirmed direct connection requires negative results for every tag.
#[derive(Clone, Copy)]
pub struct NetworkTags {
    pub anonymous_proxy: bool,
    pub tor: bool,
    pub vpn: bool,
}

/// The server binds a unique positive event ID and immutable observation
/// time to the same authenticated user generation. Missing tags are unknown.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub user_id: ActorId,
    pub user_generation: Generation,
    pub event_id: i64,
    pub observed_at: i64,
    pub country: Option<&'a str>,
    pub tags: Option<NetworkTags>,
}

/// Internal reasons only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    Blocked,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(
        self,
        tenant: i64,
        id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.id != id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test includes shared grants.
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
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(self, writer: Actor, tenant: i64) -> Result<(), Denial> {
        writer.require_direct_user(tenant, self.id, self.generation)?;
        let [write] = crate::POLICY_WRITE;
        // A different role must never supply unconfined reach to an OU grant.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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

type CountrySet = [bool; COUNTRIES.len()];

fn countries(codes: &[&str]) -> Result<CountrySet, Denial> {
    if codes.len() > COUNTRIES.len() {
        return Err(Denial::InvalidPolicy);
    }
    let mut set = [false; COUNTRIES.len()];
    for code in codes {
        let entry = country_index(code)
            .and_then(|index| set.get_mut(index))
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
    allowed: CountrySet,
    ban_anonymous: bool,
    max_age_secs: i64,
    max_replays: usize,
}

impl Floor {
    fn compile(binding: Binding, policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if policy.binding != binding
            || !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(1..=MAX_REPLAYS).contains(&policy.max_replays)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut next = Self {
            allowed: countries(policy.allow)?,
            ban_anonymous: policy.ban_anonymous,
            max_age_secs: policy.max_age_secs,
            max_replays: policy.max_replays,
        };
        // Intersect effective allows so a block survives its removal from
        // either list, including when the next snapshot is stale.
        for (allowed, blocked) in next.allowed.iter_mut().zip(countries(policy.block)?) {
            *allowed &= !blocked;
        }
        if let Some(old) = held {
            for (allowed, previous) in next.allowed.iter_mut().zip(old.allowed) {
                *allowed &= previous;
            }
            next.ban_anonymous |= old.ban_anonymous;
            next.max_age_secs = next.max_age_secs.min(old.max_age_secs);
            next.max_replays = next.max_replays.min(old.max_replays);
        }
        if !next.allowed.contains(&true) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }

    fn admit(&self, request: Request<'_>, cutoff: i64, now: i64) -> Result<(), Denial> {
        if request.event_id <= 0
            || request.observed_at < 0
            || request.observed_at <= cutoff
            || request.observed_at > now
        {
            return Err(Denial::InvalidEvidence);
        }
        let allowed = request
            .country
            .and_then(country_index)
            .and_then(|index| self.allowed.get(index))
            .copied()
            .unwrap_or(false);
        if !allowed
            || (self.ban_anonymous
                && request
                    .tags
                    .is_none_or(|t| t.anonymous_proxy || t.tor || t.vpn))
        {
            return Err(Denial::Blocked);
        }
        Ok(())
    }
}

enum Action<'a> {
    Install(Authority<'a>),
    Evaluate(Request<'a>),
}

struct Seen {
    key: (ActorId, Generation, i64),
    observed_at: i64,
}

pub struct CaRiskyCountryBlockGuard {
    binding: Binding,
    terminal: State,
    held_floor: Option<Floor>,
    last_now: i64,
    seen: Vec<Seen>,
}

impl CaRiskyCountryBlockGuard {
    /// Start closed until an authorized policy is installed.
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: None,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. Success grants no access. Unknown
    /// and quarantine are checked separately after authorization.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        match self.terminal {
            State::LegalHold => Err(Denial::LegalHold),
            State::Immutable => Err(Denial::Immutable),
            State::Locked => Err(Denial::Locked),
            State::Compromised => Err(Denial::Compromised),
            State::Revoked => Err(Denial::Revoked),
            State::Disabled => Err(Denial::Disabled),
            State::Active | State::Unknown | State::Quarantined => Ok(()),
        }
    }

    /// Install or tighten using sealed principals from the same policy write.
    pub fn set_policy(
        &mut self,
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let authority = Authority {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        };
        self.apply(writer, live, Action::Install(authority), now)
    }

    /// Evaluate one server observation at trusted Unix time in seconds.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.apply(user, live, Action::Evaluate(request), now)
    }

    fn apply(
        &mut self,
        actor: impl Into<Actor>,
        live: Live<'_>,
        action: Action<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if matches!(&action, Action::Evaluate(request) if request.binding != self.binding) {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.state)?;
        let tenant = self.binding.tenant_id;
        match &action {
            Action::Install(admin) => admin.authorize(actor.into(), tenant)?,
            Action::Evaluate(request) => actor.into().require_direct_user(
                tenant,
                request.user_id,
                request.user_generation,
            )?,
        }
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }
        if self.held_floor.is_none() && matches!(action, Action::Evaluate(_)) {
            return Err(Denial::InvalidPolicy);
        }
        let floor = Floor::compile(
            self.binding,
            live.policy.ok_or(Denial::InvalidPolicy)?,
            self.held_floor.as_ref(),
        )?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.max_age_secs)
            .ok_or(Denial::InvalidClock)?;

        // Valid server restrictions bind even on denied sign-ins. Expiry is
        // exclusive and always measured from the original observation.
        self.held_floor = Some(floor);
        self.last_now = now;
        self.seen.retain(|event| event.observed_at > cutoff);
        let Action::Evaluate(request) = action else {
            return Ok(());
        };
        floor.admit(request, cutoff, now)?;
        let key = (request.user_id, request.user_generation, request.event_id);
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
        tenant_id: 4,
        policy_id: 7,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        allow: &["CA", "DE", "JP", "NZ"],
        block: &["NZ"],
        ban_anonymous: false,
        max_age_secs: 60,
        max_replays: 4,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(POLICY),
    };
    const DIRECT: NetworkTags = NetworkTags {
        anonymous_proxy: false,
        tor: false,
        vpn: false,
    };

    fn actor() -> Actor {
        Actor {
            domain: Some(4),
            id: ActorId::new(9).unwrap(),
            generation: Generation(5),
            direct: true,
        }
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        Authority {
            id: actor().id,
            generation: actor().generation,
            admin_scope: Some(4),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            user_id: actor().id,
            user_generation: actor().generation,
            event_id: 1,
            observed_at: 0,
            country: Some("CA"),
            tags: Some(DIRECT),
        }
    }

    fn install(
        guard: &mut CaRiskyCountryBlockGuard,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        guard.apply(
            actor(),
            live,
            Action::Install(authority(&classes, &permissions)),
            now,
        )
    }

    fn guard() -> CaRiskyCountryBlockGuard {
        let mut guard = CaRiskyCountryBlockGuard::new(BINDING).unwrap();
        install(&mut guard, LIVE, 0).unwrap();
        guard
    }

    fn evaluate(
        guard: &mut CaRiskyCountryBlockGuard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        guard.apply(actor(), live, Action::Evaluate(request), now)
    }

    #[test]
    fn positive_binding_and_authorized_install_required() {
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
                CaRiskyCountryBlockGuard::new(binding),
                Err(BindingMismatch)
            ));
        }
        let mut g = CaRiskyCountryBlockGuard::new(BINDING).unwrap();
        assert_eq!(evaluate(&mut g, LIVE, request(), 0), Err(InvalidPolicy));
        assert!(g.held_floor.is_none());
        install(&mut g, LIVE, 0).unwrap();
        assert_eq!(evaluate(&mut g, LIVE, request(), 0), Ok(()));
    }

    #[test]
    fn only_the_exact_security_column_and_one_unconfined_tenant_role() {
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
        let a = authority(&classes, &all);
        assert_eq!(a.authorize(actor(), 4), Ok(()));
        for invalid in [
            Authority {
                admin_scope: None,
                ..a
            },
            Authority {
                admin_scope: Some(5),
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 2, ..a },
            Authority {
                unconfined: false,
                ..a
            },
            Authority { classes: None, ..a },
            Authority {
                classes: Some(&mixed),
                ..a
            },
            Authority {
                id: ActorId::new(10).unwrap(),
                ..a
            },
            Authority {
                generation: Generation(4),
                ..a
            },
        ] {
            assert_eq!(invalid.authorize(actor(), 4), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.delete".into()]),
            BTreeSet::from(["access.policy_write".into(), "audit.read".into()]),
        ] {
            assert_eq!(
                authority(&classes, &permissions).authorize(actor(), 4),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_clock_and_inventory() {
        let mut g = guard();
        let initial = g.held_floor;
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let admin = authority(&classes, &permissions);
        let oversized = ["CA"; 250];
        for live in [
            Live {
                state: State::Quarantined,
                ..LIVE
            },
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                policy: Some(Policy {
                    allow: &oversized,
                    ..POLICY
                }),
                ..LIVE
            },
            LIVE,
        ] {
            for invalid in [
                Actor {
                    direct: false,
                    ..actor()
                },
                Actor {
                    domain: Some(5),
                    ..actor()
                },
                Actor {
                    domain: None,
                    ..actor()
                },
                Actor {
                    generation: Generation(0),
                    ..actor()
                },
                Actor {
                    generation: Generation(1),
                    ..actor()
                },
                Actor {
                    id: ActorId::new(10).unwrap(),
                    ..actor()
                },
            ] {
                assert_eq!(
                    g.apply(invalid, live, Action::Evaluate(request()), -1),
                    Err(Forbidden)
                );
                assert_eq!(
                    g.apply(invalid, live, Action::Install(admin), -1),
                    Err(Forbidden)
                );
            }
            let spliced = Authority { roles: 2, ..admin };
            assert_eq!(
                g.apply(actor(), live, Action::Install(spliced), -1),
                Err(Forbidden)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            evaluate(&mut g, quarantine, request(), -1),
            Err(Quarantined)
        );
        assert_eq!(
            install(
                &mut g,
                Live {
                    state: State::Unknown,
                    ..LIVE
                },
                1
            ),
            Err(Forbidden)
        );
        assert!(g.held_floor == initial && g.seen.is_empty() && g.last_now == 0);
        assert_eq!(evaluate(&mut g, LIVE, request(), 0), Ok(()));
    }

    #[test]
    fn foreign_requests_neither_trigger_nor_disclose_terminal_evidence() {
        let mut g = guard();
        let terminal = Live {
            state: State::Revoked,
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 5,
                ..BINDING
            },
            Binding {
                policy_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Request {
                binding,
                ..request()
            };
            assert_eq!(evaluate(&mut g, terminal, foreign, 0), Err(BindingMismatch));
            assert_eq!(
                evaluate(
                    &mut g,
                    Live {
                        binding,
                        ..terminal
                    },
                    request(),
                    0
                ),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(BINDING, State::Active), Ok(()));
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                evaluate(&mut g, quarantine, foreign, 0),
                Err(BindingMismatch)
            );
        }
        let unauthorized = Actor {
            direct: false,
            ..actor()
        };
        assert_eq!(
            g.apply(unauthorized, terminal, Action::Evaluate(request()), -1),
            Err(Revoked)
        );
        let binding = Binding {
            generation: Generation(4),
            ..BINDING
        };
        assert_eq!(
            evaluate(
                &mut g,
                LIVE,
                Request {
                    binding,
                    ..request()
                },
                0
            ),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe(binding, State::LegalHold), Err(BindingMismatch));
        assert_eq!(install(&mut g, LIVE, 0), Err(Revoked));
    }

    #[test]
    fn terminal_reasons_upgrade_clocklessly_and_never_downgrade() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(g.observe(BINDING, state), Err(denial));
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(evaluate(&mut g, LIVE, request(), i64::MAX), Err(denial));
        }
    }

    #[test]
    fn only_assigned_uppercase_codes_in_evidence_and_both_lists() {
        assert!(COUNTRIES.is_sorted());
        for (index, code) in COUNTRIES.iter().enumerate() {
            assert_eq!(country_index(code), Some(index));
        }
        let mut g = guard();
        for code in [
            "",
            "C",
            "CAN",
            "ca",
            "Ca",
            " CA",
            "CA ",
            "C1",
            "ZZ",
            "UK",
            "XX",
            "XK",
            "AA",
            "C\u{000c}",
            "C\u{00a0}",
            "C\u{115f}",
            "C\u{1160}",
            "C\u{3164}",
            "C\u{ffa0}",
            "C\u{fe00}",
            "C\u{fe0f}",
            "C\u{e0100}",
            "C\u{e01ef}",
            "ＣＡ",
            "-0.0",
        ] {
            let input = Request {
                country: Some(code),
                ..request()
            };
            assert_eq!(evaluate(&mut g, LIVE, input, 0), Err(Blocked));
            assert!(matches!(countries(&[code]), Err(InvalidPolicy)));
        }
        for country in [None, Some("NZ"), Some("US")] {
            assert_eq!(
                evaluate(
                    &mut g,
                    LIVE,
                    Request {
                        country,
                        ..request()
                    },
                    0
                ),
                Err(Blocked)
            );
        }
        assert!(g.seen.is_empty());
        assert_eq!(evaluate(&mut g, LIVE, request(), 0), Ok(()));
    }

    #[test]
    fn stale_snapshot_cannot_relax_any_floor_even_after_a_denied_sign_in() {
        let mut g = guard();
        let strict = Policy {
            allow: &["CA", "DE", "NZ"],
            block: &["DE"],
            ban_anonymous: true,
            max_age_secs: 5,
            max_replays: 1,
            ..POLICY
        };
        let live = Live {
            policy: Some(strict),
            ..LIVE
        };
        let vpn = NetworkTags {
            vpn: true,
            ..DIRECT
        };
        let tagged = Request {
            tags: Some(vpn),
            ..request()
        };
        assert_eq!(evaluate(&mut g, live, tagged, 0), Err(Blocked));
        let loose = Live {
            policy: Some(Policy {
                block: &[],
                ..POLICY
            }),
            ..LIVE
        };
        for tags in [
            None,
            Some(vpn),
            Some(NetworkTags {
                anonymous_proxy: true,
                ..DIRECT
            }),
            Some(NetworkTags {
                tor: true,
                ..DIRECT
            }),
        ] {
            assert_eq!(
                evaluate(&mut g, loose, Request { tags, ..request() }, 0),
                Err(Blocked)
            );
        }
        for country in ["DE", "JP", "NZ"] {
            let input = Request {
                country: Some(country),
                ..request()
            };
            assert_eq!(evaluate(&mut g, loose, input, 0), Err(Blocked));
        }
        assert_eq!(evaluate(&mut g, loose, request(), 4), Ok(()));
        let second = Request {
            event_id: 2,
            observed_at: 4,
            ..request()
        };
        assert_eq!(evaluate(&mut g, loose, second, 4), Err(Capacity));
        assert_eq!(evaluate(&mut g, loose, request(), 5), Err(InvalidEvidence));
        assert_eq!(evaluate(&mut g, loose, second, 5), Ok(()));
        assert_eq!(g.seen.len(), 1);
    }

    #[test]
    fn disjoint_effective_allow_sets_leave_floor_clock_and_replays_untouched() {
        let mut g = guard();
        let first = Policy {
            allow: &["CA", "DE"],
            ..POLICY
        };
        install(
            &mut g,
            Live {
                policy: Some(first),
                ..LIVE
            },
            1,
        )
        .unwrap();
        assert_eq!(evaluate(&mut g, LIVE, request(), 2), Ok(()));
        let held = g.held_floor;
        for allow in [["JP"].as_slice(), &["CA", "JP"]] {
            let disjoint = Policy {
                allow,
                block: &["CA"],
                ban_anonymous: true,
                max_age_secs: 1,
                max_replays: 1,
                ..POLICY
            };
            assert!(Floor::compile(BINDING, disjoint, None).is_ok());
            let live = Live {
                policy: Some(disjoint),
                ..LIVE
            };
            assert_eq!(install(&mut g, live, 100), Err(InvalidPolicy));
            assert_eq!(evaluate(&mut g, live, request(), 100), Err(InvalidPolicy));
            assert!(g.held_floor == held);
            assert_eq!(g.last_now, 2);
            assert_eq!(g.seen.len(), 1);
            assert_eq!(evaluate(&mut g, LIVE, request(), 2), Err(Replay));
        }
        let other = Request {
            event_id: 2,
            country: Some("DE"),
            ..request()
        };
        assert_eq!(evaluate(&mut g, LIVE, other, 3), Ok(()));
    }

    #[test]
    fn invalid_inputs_cannot_advance_or_tighten() {
        let mut g = guard();
        assert_eq!(evaluate(&mut g, LIVE, request(), 2), Ok(()));
        let held = g.held_floor;
        let strict = Policy {
            ban_anonymous: true,
            max_age_secs: 1,
            ..POLICY
        };
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                install(
                    &mut g,
                    Live {
                        policy: Some(strict),
                        ..LIVE
                    },
                    now
                ),
                Err(InvalidClock)
            );
        }
        let excess = ["CA"; 250];
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 8,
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
                allow: &[],
                ..strict
            }),
            Some(Policy {
                allow: &excess,
                ..strict
            }),
            Some(Policy {
                block: &excess,
                ..strict
            }),
            Some(Policy {
                allow: &["CA", "CA"],
                ..strict
            }),
            Some(Policy {
                block: &["NZ", "NZ"],
                ..strict
            }),
            Some(Policy {
                allow: &["CA", "ZZ"],
                ..strict
            }),
            Some(Policy {
                block: &["XX"],
                ..strict
            }),
            Some(Policy {
                block: POLICY.allow,
                ..strict
            }),
        ] {
            assert_eq!(
                install(&mut g, Live { policy, ..LIVE }, 100),
                Err(InvalidPolicy)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 2);
        assert_eq!(evaluate(&mut g, LIVE, request(), 2), Err(Replay));
    }

    #[test]
    fn replay_is_per_user_generation_and_expired_entries_are_reclaimed() {
        let mut g = guard();
        for invalid in [
            Request {
                event_id: 0,
                ..request()
            },
            Request {
                observed_at: -1,
                ..request()
            },
            Request {
                observed_at: 1,
                ..request()
            },
        ] {
            assert_eq!(evaluate(&mut g, LIVE, invalid, 0), Err(InvalidEvidence));
        }
        for user in [
            actor(),
            Actor {
                id: ActorId::new(10).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(6),
                ..actor()
            },
        ] {
            let r = Request {
                user_id: user.id,
                user_generation: user.generation,
                ..request()
            };
            assert_eq!(g.apply(user, LIVE, Action::Evaluate(r), 0), Ok(()));
            assert_eq!(g.apply(user, LIVE, Action::Evaluate(r), 0), Err(Replay));
        }
        let tighter = Policy {
            max_replays: 1,
            max_age_secs: 3,
            ..POLICY
        };
        install(
            &mut g,
            Live {
                policy: Some(tighter),
                ..LIVE
            },
            2,
        )
        .unwrap();
        let fresh = Request {
            event_id: 2,
            observed_at: 2,
            ..request()
        };
        assert_eq!(evaluate(&mut g, LIVE, fresh, 2), Err(Capacity));
        assert_eq!(g.seen.len(), 3);
        assert_eq!(evaluate(&mut g, LIVE, request(), 2), Err(Replay));
        assert_eq!(evaluate(&mut g, LIVE, fresh, 3), Ok(()));
        assert_eq!(g.seen.len(), 1);
    }
}

//! One serialized guard per tenant, guest and generation across GAL routes.
//! Enroll with empty history. Restore all state or require a new generation
//! after state loss. The host owns live visibility checks and durable usage.
//! Keep the checked projection pinned until release. Never expose denial
//! details, search text, directory data or operation keys in diagnostics.
#![forbid(unsafe_code)]

pub use super::guest_directory_enum_ban_guard::{
    Binding, Denial, State, MAX_LOOKUPS, MAX_WINDOW_SECS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};
use Denial::{Forbidden, InvalidPolicy, InvalidTime, RateLimited};

const MAX_UTC_SECS: i64 = 253_402_300_799;
pub const MAX_ENTRIES: usize = 256;

// Closed projection vocabulary. No implicit default or "all attributes".
pub const MAIL: u8 = 1;
pub const DISPLAY_NAME: u8 = 2;
pub const ORGANIZATION: u8 = 4;
const ALL_ATTRS: u8 = MAIL | DISPLAY_NAME | ORGANIZATION;

/// Both quotas apply to the same rolling window, across sessions and searches.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub hide_gal: bool,
    pub allowed_attrs: u8,
    pub max_lookups: usize,
    pub max_entries: usize,
    pub window_secs: i64,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<Self, Denial> {
        if self.binding != binding
            || self.allowed_attrs == 0
            || self.allowed_attrs & !ALL_ATTRS != 0
            || !(1..=MAX_LOOKUPS).contains(&self.max_lookups)
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
        {
            return Err(InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let live = live.validate(self.binding)?;
        let allowed_attrs = self.allowed_attrs & live.allowed_attrs;
        if allowed_attrs == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            hide_gal: self.hide_gal || live.hide_gal,
            allowed_attrs,
            max_lookups: self.max_lookups.min(live.max_lookups),
            max_entries: self.max_entries.min(live.max_entries),
            window_secs: self.window_secs.max(live.window_secs),
        })
    }
}

/// Committed lifecycle evidence is independent of policy availability.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Classify the actual dispatch. Only a literal local-part prefix is supported
/// when the GAL is visible. Never dispatch a pattern or list a tenant.
#[derive(Clone, Copy)]
pub enum Operation<'a> {
    ExactMember(&'a str),
    Prefix(&'a str),
    Wildcard,
    EnumerateTenant,
}

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub operation: Operation<'a>,
    pub attrs: u8,
    pub limit: usize,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub search: Search<'a>,
    /// Server-verified SHA-256 operation digest, stable across retries.
    pub replay_key: [u8; 32],
}

/// Evidence for one live, visible member. Derive attrs from the actual
/// projection. The mailbox is matching evidence even if omitted from output.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub binding: Binding,
    pub member_id: ActorId,
    pub email: &'a str,
    pub attrs: u8,
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.delegated
            || !valid_generation(self.generation)
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test detects drift.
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

struct Grant<'a> {
    principal: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn authorize(&self, actor: Actor, binding: Binding) -> Result<(), Denial> {
        actor.require_direct_user(binding)?;
        // Role IDs are deduplicated. Reject global reach even if a local
        // assignment of the same role also supplies an enforced domain.
        if actor.guest
            || actor.id == binding.guest_id
            || self.principal != (actor.id, actor.generation)
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("security.write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

// Validate before canonicalization so no escape, whitespace or invisible
// character can be normalized into a different query or directory address.
struct Domain<'a>(&'a str);

impl Domain<'_> {
    fn to_canonical(&self) -> Option<String> {
        let raw = self.0;
        if raw.len() > 253
            || !raw.contains('.')
            || raw.split('.').any(|label| {
                !(1..=63).contains(&label.len())
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || label.get(2..4) == Some("--")
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        let mut name = String::new();
        name.try_reserve_exact(raw.len()).ok()?;
        name.push_str(raw);
        name.make_ascii_lowercase();
        Some(name)
    }
}

fn literal_local(local: &str) -> bool {
    local.len() <= 64
        && local
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'))
        })
}

fn exact_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, host)) = email.split_once('@') else {
        return false;
    };
    if !literal_local(local) {
        return false;
    }
    let Some(canonical) = Domain(host).to_canonical() else {
        return false;
    };
    matches!(url::Host::parse(&canonical), Ok(url::Host::Domain(name)) if name == canonical)
}

impl Search<'_> {
    fn validate(self, floor: Policy) -> Result<(), Denial> {
        if self.attrs == 0
            || self.attrs & !floor.allowed_attrs != 0
            || self.limit == 0
            || self.limit > floor.max_entries
        {
            return Err(Forbidden);
        }
        match self.operation {
            Operation::ExactMember(email) if self.limit == 1 && exact_email(email) => Ok(()),
            Operation::Prefix(prefix)
                if !floor.hide_gal && prefix.len() >= 3 && literal_local(prefix) =>
            {
                Ok(())
            }
            _ => Err(Forbidden),
        }
    }

    fn matches(self, binding: Binding, entry: &Entry<'_>) -> bool {
        entry.binding == binding
            && entry.member_id != binding.guest_id
            && entry.attrs == self.attrs
            && match self.operation {
                Operation::ExactMember(email) => entry.email == email,
                Operation::Prefix(prefix) => {
                    exact_email(entry.email) && entry.email.starts_with(prefix)
                }
                _ => false,
            }
    }
}

struct Charge {
    at: i64,
    key: CtOutput<Sha256>,
    entries: usize,
}

pub struct GuestDirectoryHidePinGuard {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl GuestDirectoryHidePinGuard {
    /// Only a direct, single-role tenant security administrator may enroll.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy,
    ) -> Result<Self, Denial> {
        Self::enroll(binding, approved, || {
            Grant {
                principal: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                global: !admin.global_permissions().is_empty(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(user.into(), binding)
        })
    }

    fn enroll(
        binding: Binding,
        approved: Policy,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || !valid_generation(binding.generation) {
            return Err(Forbidden);
        }
        authorize()?;
        Ok(Self {
            binding,
            held_floor: approved.validate(binding)?,
            terminal: None,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Clockless terminal evidence only. Quarantine is transient and checked
    /// at dispatch after authenticating the guest. Observation grants no access.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        use Denial::{Compromised, Disabled, Immutable, LegalHold, Locked, Revoked};
        let held = self.terminal;
        self.terminal = if live.state == State::LegalHold || held == Some(LegalHold) {
            Some(LegalHold)
        } else if live.state == State::Immutable || held == Some(Immutable) {
            Some(Immutable)
        } else if live.state == State::Locked || held == Some(Locked) {
            Some(Locked)
        } else if live.compromised || held == Some(Compromised) {
            Some(Compromised)
        } else if live.revoked || held == Some(Revoked) {
            Some(Revoked)
        } else if live.state == State::Disabled {
            Some(Disabled)
        } else {
            held
        };
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use trusted UTC Unix seconds. Resolve only within the supplied binding,
    /// by literal comparison, under live grants. Bound the read by search.limit.
    /// Supply None on incomplete, ambiguous or unverifiable evidence. Success
    /// covers only this exact projection, with no further reads or expansion.
    pub fn authorize<'q, 'e>(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request<'q>,
        now: i64,
        resolve: impl FnOnce(Binding, Search<'q>) -> Option<&'e [Entry<'e>]>,
    ) -> Result<(), Denial> {
        self.check(
            live,
            request,
            now,
            |b| Actor::from(user).authorize(b),
            resolve,
        )
    }

    fn check<'q, 'e>(
        &mut self,
        live: Live,
        request: Request<'q>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
        resolve: impl FnOnce(Binding, Search<'q>) -> Option<&'e [Entry<'e>]>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Forbidden),
        }

        let next = self
            .held_floor
            .intersect(live.policy.ok_or(InvalidPolicy)?)?;
        if !(0..=MAX_UTC_SECS).contains(&now) || now < self.last_now {
            return Err(InvalidTime);
        }
        let cutoff = now.checked_sub(next.window_secs).ok_or(InvalidTime)?;
        let oldest = now.checked_sub(MAX_WINDOW_SECS).ok_or(InvalidTime)?;

        // Commit valid tightening even when the search itself is refused.
        self.held_floor = next;
        self.last_now = now;
        while self.charges.front().is_some_and(|c| c.at <= oldest) {
            self.charges.pop_front();
        }

        let search = request.search;
        search.validate(next)?;
        let binding = self.binding;
        let charge = self.reserve(request.replay_key, search.limit, cutoff, now)?;
        // Charge misses and malformed inventories too. Never release a partial
        // page or use the caller's declared size as evidence of returned rows.
        let entries = resolve(binding, search).ok_or(Forbidden)?;
        if entries.is_empty()
            || entries.len() > search.limit
            || !entries.iter().all(|e| search.matches(binding, e))
        {
            return Err(Forbidden);
        }
        charge.entries = entries.len();
        Ok(())
    }

    fn reserve(
        &mut self,
        digest: [u8; 32],
        limit: usize,
        cutoff: i64,
        now: i64,
    ) -> Result<&mut Charge, Denial> {
        let key = CtOutput::<Sha256>::new(digest.into());
        if key == CtOutput::new(Default::default()) {
            return Err(Forbidden);
        }
        let mut replay = false;
        let mut lookups = 0usize;
        let mut entries = 0usize;
        for charge in self.charges.iter().rev().take_while(|c| c.at > cutoff) {
            replay |= charge.key == key;
            lookups = lookups.checked_add(1).ok_or(RateLimited)?;
            entries = entries.checked_add(charge.entries).ok_or(RateLimited)?;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if lookups >= self.held_floor.max_lookups
            || entries.checked_add(limit).ok_or(RateLimited)? > self.held_floor.max_entries
        {
            return Err(RateLimited);
        }

        // Preserve history for later window extensions. An interval including
        // an evicted charge already contains the full quota of newer lookups.
        while self.charges.len() >= self.held_floor.max_lookups {
            self.charges.pop_front();
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            at: now,
            key,
            entries: 0,
        });
        self.charges.back_mut().ok_or(Denial::Capacity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const EMAIL: &str = "member+one@host.example";

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            generation: Generation(3),
        }
    }

    fn guest() -> Actor {
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(binding().tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn direct(b: Binding) -> Result<(), Denial> {
        guest().authorize(b)
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            hide_gal: false,
            allowed_attrs: ALL_ATTRS,
            max_lookups: 3,
            max_entries: 4,
            window_secs: 10,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Active,
            revoked: false,
            compromised: false,
            policy: Some(policy()),
        }
    }

    fn guard() -> GuestDirectoryHidePinGuard {
        GuestDirectoryHidePinGuard::enroll(binding(), policy(), || Ok(())).unwrap()
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            search: Search {
                operation: Operation::ExactMember(EMAIL),
                attrs: MAIL,
                limit: 1,
            },
            replay_key: [key; 32],
        }
    }

    fn prefix(key: u8, limit: usize) -> Request<'static> {
        Request {
            search: Search {
                operation: Operation::Prefix("mem"),
                attrs: MAIL,
                limit,
            },
            ..request(key)
        }
    }

    fn member() -> Entry<'static> {
        Entry {
            binding: binding(),
            member_id: id(21),
            email: EMAIL,
            attrs: MAIL,
        }
    }

    fn no_read(_: Binding, _: Search<'_>) -> Option<&'static [Entry<'static>]> {
        panic!("unexpected directory read")
    }

    fn lookup(g: &mut GuestDirectoryHidePinGuard, key: u8, now: i64) -> Result<(), Denial> {
        let entries = [member()];
        g.check(live(), request(key), now, direct, |b, search| {
            assert!(b == binding());
            assert!(matches!(search.operation, Operation::ExactMember(EMAIL)));
            Some(&entries)
        })
    }

    #[test]
    fn security_permissions_match_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn enrollment_binds_the_direct_admin_session_independently_of_the_guest() {
        let actor = Actor {
            id: id(4),
            guest: false,
            generation: Generation(8),
            ..guest()
        };
        let classes = BTreeSet::from([String::from("security")]);
        let permissions =
            BTreeSet::from([String::from("security.write"), String::from("users.read")]);
        let grant = Grant {
            principal: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(grant.authorize(actor, binding()), Ok(()));
        let all = SECURITY_PERMISSIONS
            .iter()
            .map(|p| String::from(*p))
            .collect();
        assert_eq!(
            Grant {
                permissions: &all,
                ..grant
            }
            .authorize(actor, binding()),
            Ok(())
        );
        let invalid_policy = Policy {
            allowed_attrs: 0,
            ..policy()
        };
        for invalid in [
            Grant {
                principal: (id(5), actor.generation),
                ..grant
            },
            Grant {
                principal: (actor.id, binding().generation),
                ..grant
            },
            Grant {
                admin_scope: None,
                ..grant
            },
            Grant {
                admin_scope: Some(8),
                ..grant
            },
            Grant { roles: 0, ..grant },
            Grant { roles: 2, ..grant },
            Grant {
                global: true,
                ..grant
            },
            Grant {
                unconfined: false,
                ..grant
            },
            Grant {
                classes: None,
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["security".into(), "system".into()])),
                ..grant
            },
            Grant {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..grant
            },
        ] {
            assert!(matches!(
                GuestDirectoryHidePinGuard::enroll(binding(), invalid_policy, || invalid
                    .authorize(actor, binding())),
                Err(Forbidden)
            ));
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "security.write.extra",
        ] {
            let mut bad = permissions.clone();
            bad.insert(extra.into());
            assert_eq!(
                Grant {
                    permissions: &bad,
                    ..grant
                }
                .authorize(actor, binding()),
                Err(Forbidden)
            );
        }
        for invalid in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                id: binding().guest_id,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
        ] {
            assert_eq!(
                Grant {
                    principal: (invalid.id, invalid.generation),
                    ..grant
                }
                .authorize(invalid, binding()),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn invalid_resource_binding_precedes_enrollment() {
        for bad in [
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
            Binding {
                tenant_id: 0,
                ..binding()
            },
        ] {
            assert!(matches!(
                GuestDirectoryHidePinGuard::enroll(bad, policy(), || panic!()),
                Err(Forbidden)
            ));
        }
    }

    #[test]
    fn foreign_bindings_cannot_probe_or_set_fences() {
        let mut g = guard();
        let event = Live {
            state: State::LegalHold,
            ..live()
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: id(12),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let wrong = Request {
                binding: foreign,
                ..request(1)
            };
            assert_eq!(
                g.check(event, wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live()), Ok(()));
            let quarantined = Live {
                state: State::Quarantined,
                ..event
            };
            assert_eq!(
                g.check(quarantined, wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            let mut closed = guard();
            assert_eq!(closed.observe(event), Err(LegalHold));
            assert_eq!(
                closed.check(live(), wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            assert_eq!(
                closed.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_auth_and_only_escalates() {
        let mut g = guard();
        let clean = Live {
            policy: None,
            ..live()
        };
        for (event, denial) in [
            (
                Live {
                    state: State::Disabled,
                    ..clean
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..clean
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..clean
                },
                Compromised,
            ),
            (
                Live {
                    state: State::Locked,
                    ..clean
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..clean
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..clean
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(event, request(1), i64::MAX, |_| panic!(), no_read),
                Err(denial)
            );
            assert_eq!(g.observe(clean), Err(denial));
            assert_eq!(
                g.observe(Live {
                    state: State::Disabled,
                    ..clean
                }),
                Err(denial)
            );
        }
        let mut g = guard();
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..clean
            }),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..clean
            }),
            Err(Compromised)
        );
    }

    #[test]
    fn direct_guest_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let missing = Live {
            policy: None,
            ..live()
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..missing
        };
        for bad in [
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                id: id(12),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
        ] {
            for evidence in [missing, quarantine] {
                assert_eq!(
                    g.check(evidence, request(1), -1, |b| bad.authorize(b), no_read),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.check(quarantine, request(1), -1, direct, no_read),
            Err(Quarantined)
        );
        assert_eq!(
            g.check(missing, request(1), 0, direct, no_read),
            Err(InvalidPolicy)
        );
        assert_eq!(lookup(&mut g, 1, 0), Ok(()));
    }

    #[test]
    fn hidden_gal_accepts_only_exact_single_member_lookups() {
        let mut g = guard();
        let hidden = Live {
            policy: Some(Policy {
                hide_gal: true,
                ..policy()
            }),
            ..live()
        };
        for operation in [
            Operation::Prefix("mem"),
            Operation::Wildcard,
            Operation::EnumerateTenant,
            Operation::ExactMember("mem"),
            Operation::ExactMember("*@host.example"),
        ] {
            let mut req = request(1);
            req.search.operation = operation;
            assert_eq!(g.check(hidden, req, 0, direct, no_read), Err(Forbidden));
        }
        let mut req = request(1);
        req.search.limit = 2;
        assert_eq!(g.check(hidden, req, 0, direct, no_read), Err(Forbidden));
        assert!(g.charges.is_empty());
        assert_eq!(lookup(&mut g, 1, 0), Ok(()));
    }

    #[test]
    fn invalid_queries_and_projections_never_touch_inventory() {
        let mut g = guard();
        let mut reject = |search: Search<'_>| {
            let req = Request {
                search,
                ..request(1)
            };
            assert_eq!(g.check(live(), req, 0, direct, no_read), Err(Forbidden));
        };
        let base = request(1).search;
        for operation in [
            Operation::Wildcard,
            Operation::EnumerateTenant,
            Operation::Prefix(""),
            Operation::Prefix("me"),
            Operation::Prefix("mem*"),
            Operation::Prefix("-0.0"),
            Operation::Prefix("mem%"),
            Operation::Prefix(&"m".repeat(65)),
        ] {
            reject(Search { operation, ..base });
        }
        for email in [
            "",
            "-0.0",
            "@host.example",
            "a..b@host.example",
            "a@host",
            "a@-host.example",
            "a@host.example.",
            "a@127.1",
            "a@[::1]",
            "a@0x7f.1",
            "a%2a@host.example",
            "a_@host.example",
            "a?@host.example",
            "a@*.example",
            "a@@host.example",
            "a@xn--x.example",
            "a@host.example,b@host.example",
            &format!("{}@host.example", "a".repeat(65)),
            &format!("a@{}.example", "b".repeat(64)),
            &"x".repeat(255),
        ] {
            reject(Search {
                operation: Operation::ExactMember(email),
                ..base
            });
        }
        for attrs in [0, 8, u8::MAX] {
            reject(Search { attrs, ..base });
        }
        for limit in [0, 5, usize::MAX] {
            reject(Search {
                limit,
                ..prefix(1, 1).search
            });
        }
        assert_eq!(
            g.check(live(), request(0), 0, direct, no_read),
            Err(Forbidden)
        );
        assert!(g.charges.is_empty());
    }

    #[test]
    fn controls_bidi_whitespace_fillers_and_variation_selectors_are_not_literals() {
        for ch in [
            '\0',
            '\n',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            ' ',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{200b}',
            '\u{200e}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!literal_local(&format!("me{ch}m")));
            assert!(!exact_email(&format!("me{ch}m@host.example")));
            assert!(!exact_email(&format!("mem@ho{ch}st.example")));
        }
        assert!(exact_email("member+one@HOST.Example"));
    }

    #[test]
    fn invalid_inventories_and_misses_are_charged_before_release() {
        let other = Binding {
            tenant_id: 8,
            ..binding()
        };
        for bad in [
            Entry {
                binding: other,
                ..member()
            },
            Entry {
                member_id: binding().guest_id,
                ..member()
            },
            Entry {
                attrs: MAIL | DISPLAY_NAME,
                ..member()
            },
            Entry {
                email: "other@host.example",
                ..member()
            },
        ] {
            let mut g = guard();
            let rows = [bad];
            assert_eq!(
                g.check(live(), request(1), 0, direct, |_, _| Some(&rows)),
                Err(Forbidden)
            );
            assert_eq!(g.check(live(), request(1), 1, direct, no_read), Err(Replay));
            assert_eq!(
                g.check(live(), request(2), 1, direct, |_, _| None),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(live(), request(3), 2, direct, |_, _| Some(&[])),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(live(), request(4), 2, direct, no_read),
                Err(RateLimited)
            );
        }
    }

    #[test]
    fn literal_prefix_checks_the_whole_page_and_both_size_caps() {
        let mut g = guard();
        let page = [
            member(),
            Entry {
                member_id: id(22),
                email: "member2@host.example",
                ..member()
            },
        ];
        for email in ["different@host.example", "mem\u{fe00}ber@host.example"] {
            let rows = [member(), Entry { email, ..page[1] }];
            assert_eq!(
                g.check(live(), prefix(1, 2), 0, direct, |_, _| Some(&rows)),
                Err(Forbidden)
            );
            g = guard();
        }
        assert_eq!(
            g.check(live(), prefix(1, 1), 0, direct, |_, _| Some(&page)),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(live(), prefix(2, 4), 0, direct, |_, _| Some(&page)),
            Ok(())
        );
        assert_eq!(
            g.check(live(), prefix(3, 3), 1, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(live(), prefix(3, 2), 1, direct, |_, _| Some(&page)),
            Ok(())
        );
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_cap_or_visibility() {
        let mut g = guard();
        assert_eq!(lookup(&mut g, 1, 0), Ok(()));
        let tight = Policy {
            hide_gal: true,
            allowed_attrs: MAIL,
            max_lookups: 1,
            max_entries: 2,
            window_secs: 20,
            ..policy()
        };
        let narrowed = Live {
            policy: Some(tight),
            ..live()
        };
        assert_eq!(
            g.check(narrowed, prefix(2, 1), 1, direct, no_read),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(live(), request(2), 11, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(live(), prefix(2, 1), 20, direct, no_read),
            Err(Forbidden)
        );
        let mut req = request(2);
        req.search.attrs = DISPLAY_NAME;
        assert_eq!(g.check(live(), req, 20, direct, no_read), Err(Forbidden));
        assert_eq!(lookup(&mut g, 2, 20), Ok(()));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn partial_overlap_and_longer_window_restrict_already_returned_entries() {
        let mut g = guard();
        let first = Live {
            policy: Some(Policy {
                allowed_attrs: MAIL | DISPLAY_NAME,
                ..policy()
            }),
            ..live()
        };
        let page = [
            member(),
            Entry {
                member_id: id(22),
                email: "member2@host.example",
                ..member()
            },
        ];
        assert_eq!(
            g.check(first, prefix(1, 2), 0, direct, |_, _| Some(&page)),
            Ok(())
        );
        let second = Live {
            policy: Some(Policy {
                allowed_attrs: MAIL | ORGANIZATION,
                max_entries: 2,
                window_secs: 20,
                ..policy()
            }),
            ..live()
        };
        assert_eq!(
            g.check(second, request(2), 11, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(live(), request(2), 19, direct, no_read),
            Err(RateLimited)
        );
        for attrs in [DISPLAY_NAME, ORGANIZATION, MAIL | DISPLAY_NAME] {
            let mut req = request(2);
            req.search.attrs = attrs;
            assert_eq!(g.check(live(), req, 20, direct, no_read), Err(Forbidden));
        }
        assert_eq!(lookup(&mut g, 2, 20), Ok(()));
    }

    #[test]
    fn disjoint_attrs_do_not_poison_the_floor_clock_or_replay_cache() {
        let mut g = guard();
        let first = Policy {
            allowed_attrs: MAIL,
            ..policy()
        };
        let evidence = Live {
            policy: Some(first),
            ..live()
        };
        let row = [member()];
        assert_eq!(
            g.check(evidence, request(1), 5, direct, |_, _| Some(&row)),
            Ok(())
        );
        let disjoint = Policy {
            allowed_attrs: DISPLAY_NAME,
            max_entries: 1,
            hide_gal: true,
            ..policy()
        };
        let bad = Live {
            policy: Some(disjoint),
            ..live()
        };
        assert_eq!(
            g.check(bad, request(2), MAX_UTC_SECS, direct, no_read),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == first);
        assert_eq!(g.last_now, 5);
        assert_eq!(g.charges.len(), 1);
        assert_eq!(
            g.check(evidence, request(1), 6, direct, no_read),
            Err(Replay)
        );
        assert_eq!(lookup(&mut g, 2, 6), Ok(()));
    }

    #[test]
    fn invalid_policy_or_time_never_commits_tightening() {
        let mut g = guard();
        assert_eq!(lookup(&mut g, 1, 5), Ok(()));
        let tight = Policy {
            hide_gal: true,
            max_lookups: 1,
            ..policy()
        };
        for bad in [
            Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..tight
            },
            Policy {
                allowed_attrs: 0,
                ..tight
            },
            Policy {
                allowed_attrs: ALL_ATTRS | 8,
                ..tight
            },
            Policy {
                window_secs: 0,
                ..tight
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..tight
            },
            Policy {
                max_entries: 0,
                ..tight
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..tight
            },
            Policy {
                max_lookups: 0,
                ..tight
            },
            Policy {
                max_lookups: MAX_LOOKUPS + 1,
                ..tight
            },
        ] {
            let evidence = Live {
                policy: Some(bad),
                ..live()
            };
            assert_eq!(
                g.check(evidence, request(2), MAX_UTC_SECS, direct, no_read),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_UTC_SECS + 1, i64::MAX] {
            let evidence = Live {
                policy: Some(tight),
                ..live()
            };
            assert_eq!(
                g.check(evidence, request(2), now, direct, no_read),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == policy());
        assert_eq!(g.last_now, 5);
        assert_eq!(g.check(live(), request(1), 6, direct, no_read), Err(Replay));
        assert_eq!(lookup(&mut g, 2, 6), Ok(()));
    }

    #[test]
    fn expiry_is_per_key_and_retains_bounded_history_for_window_growth() {
        let mut g = guard();
        assert_eq!(lookup(&mut g, 1, 0), Ok(()));
        assert_eq!(lookup(&mut g, 2, 4), Ok(()));
        assert_eq!(lookup(&mut g, 1, 10), Ok(()));
        assert_eq!(
            g.check(live(), request(2), 13, direct, no_read),
            Err(Replay)
        );
        assert_eq!(lookup(&mut g, 3, 14), Ok(()));
        assert_eq!(g.charges.len(), 3);
        let extended = Live {
            policy: Some(Policy {
                window_secs: 20,
                ..policy()
            }),
            ..live()
        };
        assert_eq!(
            g.check(extended, request(2), 15, direct, no_read),
            Err(Replay)
        );
        assert_eq!(
            g.check(live(), request(4), 15, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(lookup(&mut g, 2, 24), Ok(()));
        assert_eq!(lookup(&mut g, 3, MAX_UTC_SECS), Ok(()));
        assert_eq!(g.charges.len(), 1);
    }
}

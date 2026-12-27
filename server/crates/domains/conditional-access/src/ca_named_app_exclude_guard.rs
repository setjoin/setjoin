//! Serialize full exclusion-list replacements and lifecycle events for one
//! tenant policy generation. Only a successful evaluation admits that exact
//! replacement. It never exempts a sign-in. The host owns transaction-time
//! revalidation, persistence and audit. Restore the floor, terminal evidence,
//! clock and unexpired operation history before reuse or rotate the generation.
//! Keep all snapshots, principals and operation keys out of diagnostics.
#![forbid(unsafe_code)]

pub use crate::location_named_range_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
/// Maximum size of each server allowlist or directory lookup result.
pub const MAX_APPS: usize = 4096;
/// Hard ceiling on the complete replacement, including previously excluded apps.
pub const MAX_EXCLUSIONS: usize = 128;
pub const MAX_AGE_SECS: i64 = 300;
pub const MAX_REPLAYS: usize = 4096;

/// Server limits. Disabling exclusions still permits clearing the list.
/// The eligible ID set must be nonempty even when exclusions are disabled.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allowed_exclusions: &'a [i64],
    pub allow_exclusions: bool,
    pub max_exclusions: usize,
    pub max_age_secs: i64,
    pub max_replays: usize,
}

/// Resolve aliases to the canonical resource in the trusted tenant directory.
/// Classify any app with a protected surface as protected, including proxies.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AppKind {
    Standard,
    AdminPortal,
    ManagementPortal,
    Graph,
    Bypass,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct App {
    pub tenant_id: i64,
    pub app_id: i64,
    pub kind: AppKind,
}

/// In order of increasing priority. Supply the strongest matching evidence.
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

/// Independently resolved server evidence, including exactly one directory
/// record per requested app. Deliver known stops even when reads fail.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
    pub inventory: &'a [App],
}

/// Supply the complete proposed list of canonical IDs. Mark any wildcard,
/// skip-MFA or skip-CA directive as bypass. The server must verify the unique
/// operation digest binds the actor, session, binding, issuance and proposal.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub excluded_app_ids: &'a [i64],
    pub bypass: bool,
    pub operation_sha256: [u8; 32],
    pub issued_at: i64,
}

/// Internal codes only. Return a uniform denial to clients.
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
    InvalidExclusion,
    Capacity,
    Replay,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared grants. The catalog parity test detects drift.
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
        // The two sealed session generations agree independently of the policy.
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
        // Unrestricted reach and write must belong to the same tenant role.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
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

// Validate raw cardinality before allocation and reject duplicates rather
// than silently changing the document the administrator approved.
fn sorted_ids(ids: &[i64], invalid: Denial) -> Result<Vec<i64>, Denial> {
    if ids.len() > MAX_APPS || ids.iter().any(|&id| id <= 0) {
        return Err(invalid);
    }
    let mut sorted = Vec::new();
    sorted
        .try_reserve(ids.len())
        .map_err(|_| Denial::Capacity)?;
    sorted.extend_from_slice(ids);
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != ids.len() {
        return Err(invalid);
    }
    Ok(sorted)
}

#[derive(Eq, PartialEq)]
struct Floor {
    allowed: Vec<i64>,
    allow_exclusions: bool,
    max_exclusions: usize,
    max_age_secs: i64,
    max_replays: usize,
}

impl Floor {
    fn compile(binding: Binding, policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if policy.binding != binding
            || !(1..=MAX_EXCLUSIONS).contains(&policy.max_exclusions)
            || !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(1..=MAX_REPLAYS).contains(&policy.max_replays)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut next = Self {
            allowed: sorted_ids(policy.allowed_exclusions, Denial::InvalidPolicy)?,
            allow_exclusions: policy.allow_exclusions,
            max_exclusions: policy.max_exclusions,
            max_age_secs: policy.max_age_secs,
            max_replays: policy.max_replays,
        };
        if let Some(old) = held {
            next.allowed
                .retain(|id| old.allowed.binary_search(id).is_ok());
            next.allow_exclusions &= old.allow_exclusions;
            next.max_exclusions = next.max_exclusions.min(old.max_exclusions);
            next.max_age_secs = next.max_age_secs.min(old.max_age_secs);
            next.max_replays = next.max_replays.min(old.max_replays);
        }
        if next.allowed.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }

    fn validate_list(&self, request: Request<'_>, inventory: &[App]) -> Result<(), Denial> {
        let ids = request.excluded_app_ids;
        if request.bypass || (!self.allow_exclusions && !ids.is_empty()) {
            return Err(Denial::Forbidden);
        }
        if ids.len() > self.max_exclusions || inventory.len() > MAX_APPS {
            return Err(Denial::Capacity);
        }
        let requested = sorted_ids(ids, Denial::InvalidExclusion)?;
        for id in requested {
            let mut matches = inventory.iter().filter(|app| app.app_id == id);
            let app = matches.next().ok_or(Denial::InvalidExclusion)?;
            // No policy, including an explicit allow, can exempt a protected
            // portal. Refuse conflicting directory records in either order.
            if matches.next().is_some()
                || app.tenant_id != request.binding.tenant_id
                || app.kind != AppKind::Standard
                || self.allowed.binary_search(&id).is_err()
            {
                return Err(Denial::InvalidExclusion);
            }
        }
        Ok(())
    }
}

struct Seen {
    key: CtOutput<Sha256>,
    issued_at: i64,
}

pub struct CaNamedAppExcludeGuard {
    binding: Binding,
    terminal: State,
    held_floor: Floor,
    last_now: i64,
    seen: Vec<Seen>,
}

impl CaNamedAppExcludeGuard {
    /// Start with the independently approved limits for this generation.
    pub fn new(binding: Binding, ceiling: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: Floor::compile(binding, ceiling, None)?,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. Success never grants authority.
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

    /// Use both principals from the same direct session and trusted Unix seconds.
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
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = Floor::compile(self.binding, policy, Some(&self.held_floor))?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.max_age_secs)
            .ok_or(Denial::InvalidClock)?;

        // Valid restrictions survive even a refused proposal. Use the original
        // issue time for both freshness and eviction under a tightened window.
        self.held_floor = floor;
        self.last_now = now;
        self.seen.retain(|entry| entry.issued_at > cutoff);
        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || !(0..=now).contains(&request.issued_at)
            || request.issued_at <= cutoff
        {
            return Err(Denial::InvalidEvidence);
        }
        if self.seen.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        self.held_floor.validate_list(request, live.inventory)?;
        if self.seen.len() >= self.held_floor.max_replays {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(Seen {
            key,
            issued_at: request.issued_at,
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
        allowed_exclusions: &[30, 10, 20],
        allow_exclusions: true,
        max_exclusions: 3,
        max_age_secs: 60,
        max_replays: 4,
    };
    const fn app(app_id: i64) -> App {
        App {
            tenant_id: BINDING.tenant_id,
            app_id,
            kind: AppKind::Standard,
        }
    }
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(POLICY),
        inventory: &[app(10), app(20), app(30), app(40)],
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        excluded_app_ids: &[10],
        bypass: false,
        operation_sha256: [1; 32],
        issued_at: 0,
    };

    fn guard() -> CaNamedAppExcludeGuard {
        CaNamedAppExcludeGuard::new(BINDING, POLICY).unwrap()
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let session = (ActorId::new(8).unwrap(), Generation(9));
        Authority {
            user: session,
            domain: Some(4),
            direct: true,
            admin: session,
            admin_scope: Some(4),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        authority(&classes, &permissions).authorize(tenant)
    }

    #[test]
    fn only_one_direct_tenant_security_role_can_write() {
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
        let other = BTreeSet::from(["system".into()]);
        let a = authority(&classes, &all);
        assert_ne!(a.user.1, BINDING.generation);
        assert_eq!(a.authorize(4), Ok(()));
        assert_eq!(authorized(4), Ok(()));
        let zero = (a.user.0, Generation(0));
        for bad in [
            Authority { direct: false, ..a },
            Authority { domain: None, ..a },
            Authority {
                domain: Some(5),
                ..a
            },
            Authority {
                user: zero,
                admin: zero,
                ..a
            },
            Authority {
                admin: (a.user.0, BINDING.generation),
                ..a
            },
            Authority {
                admin: (ActorId::new(9).unwrap(), a.user.1),
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 2, ..a },
            Authority {
                admin_scope: None,
                ..a
            },
            Authority {
                admin_scope: Some(5),
                ..a
            },
            Authority { global: true, ..a },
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
                classes: Some(&other),
                ..a
            },
        ] {
            assert_eq!(bad.authorize(4), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.delete".into()]),
            BTreeSet::from(["access.policy_write".into(), "unknown".into()]),
        ] {
            assert_eq!(
                authority(&classes, &permissions).authorize(4),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_observation_and_disclosure() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                policy_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                CaNamedAppExcludeGuard::new(binding, Policy { binding, ..POLICY }),
                Err(BindingMismatch)
            ));
        }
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
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let stop = Live {
                state: State::LegalHold,
                ..LIVE
            };
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            for live in [stop, quarantine] {
                assert_eq!(g.check(live, foreign, 0, authorized), Err(BindingMismatch));
                assert_eq!(
                    g.check(Live { binding, ..live }, REQUEST, 0, authorized),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(g.check(stop, foreign, 0, authorized), Err(BindingMismatch));
            assert_eq!(g.observe(binding, State::LegalHold), Err(BindingMismatch));
            assert_eq!(g.observe(BINDING, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_and_can_only_escalate() {
        let mut g = guard();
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
                policy: None,
                ..LIVE
            };
            assert_eq!(
                g.check(live, REQUEST, i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(reason));
            assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Err(reason));
        }
        assert_eq!(g.last_now, 0);
        assert!(g.seen.is_empty());
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let oversized = vec![app(10); MAX_APPS + 1];
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                inventory: &oversized,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [1, i64::MAX] {
                assert_eq!(
                    g.check(live, REQUEST, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.observe(BINDING, State::Quarantined), Ok(()));
        assert_eq!(
            g.check(quarantine, REQUEST, -1, authorized),
            Err(Quarantined)
        );
        let unknown = Live {
            state: State::Unknown,
            ..LIVE
        };
        assert_eq!(g.check(unknown, REQUEST, 1, authorized), Err(Forbidden));
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
    }

    #[test]
    fn protected_or_ambiguous_targets_never_pass_even_when_explicitly_allowed() {
        let mut g = guard();
        let request = Request {
            excluded_app_ids: &[20, 10],
            ..REQUEST
        };
        for kind in [
            AppKind::AdminPortal,
            AppKind::ManagementPortal,
            AppKind::Graph,
            AppKind::Bypass,
            AppKind::Unknown,
        ] {
            let protected = App { kind, ..app(10) };
            for inventory in [
                &[app(20), protected][..],
                &[app(20), app(10), protected],
                &[app(20), protected, app(10)],
            ] {
                assert_eq!(
                    g.check(Live { inventory, ..LIVE }, request, 0, authorized),
                    Err(InvalidExclusion)
                );
            }
        }
        for inventory in [
            &[app(20)][..],
            &[
                app(20),
                App {
                    tenant_id: 5,
                    ..app(10)
                },
            ],
            &[app(20), app(10), app(10)],
        ] {
            assert_eq!(
                g.check(Live { inventory, ..LIVE }, request, 0, authorized),
                Err(InvalidExclusion)
            );
        }
        let bypass = Request {
            bypass: true,
            excluded_app_ids: &[],
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, bypass, 0, authorized), Err(Forbidden));
        assert_eq!(g.check(LIVE, request, 0, authorized), Ok(()));
    }

    #[test]
    fn count_is_for_the_complete_list_before_deduplication() {
        let mut g = guard();
        for ids in [&[0][..], &[-1], &[10, 10], &[40]] {
            let request = Request {
                excluded_app_ids: ids,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, request, 0, authorized), Err(InvalidExclusion));
        }
        let oversized = vec![app(10); MAX_APPS + 1];
        assert_eq!(
            g.check(
                Live {
                    inventory: &oversized,
                    ..LIVE
                },
                REQUEST,
                0,
                authorized
            ),
            Err(Capacity)
        );
        let over = Request {
            excluded_app_ids: &[10, 20, 30, 10],
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, over, 0, authorized), Err(Capacity));
        let at_cap = Request {
            excluded_app_ids: &[30, 10, 20],
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, at_cap, 0, authorized), Ok(()));
    }

    #[test]
    fn hard_ceiling_is_inclusive_and_independent_of_the_catalog_size() {
        let ids: Vec<_> = (1..=i64::try_from(MAX_APPS).unwrap()).collect();
        let inventory: Vec<_> = ids.iter().copied().map(app).collect();
        let policy = Policy {
            allowed_exclusions: &ids,
            max_exclusions: MAX_EXCLUSIONS,
            ..POLICY
        };
        let live = Live {
            policy: Some(policy),
            inventory: &inventory,
            ..LIVE
        };
        let mut g = CaNamedAppExcludeGuard::new(BINDING, policy).unwrap();
        let over = Request {
            excluded_app_ids: &ids[..=MAX_EXCLUSIONS],
            ..REQUEST
        };
        let full = Request {
            excluded_app_ids: &ids[..MAX_EXCLUSIONS],
            ..REQUEST
        };
        assert_eq!(g.check(live, over, 0, authorized), Err(Capacity));
        assert_eq!(g.check(live, full, 0, authorized), Ok(()));
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_time_change_no_history() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, REQUEST, -1, authorized), Err(InvalidClock));
        assert_eq!(g.check(LIVE, REQUEST, 1, authorized), Ok(()));
        let restrictive = Policy {
            allowed_exclusions: &[20],
            allow_exclusions: false,
            max_exclusions: 1,
            max_age_secs: 1,
            max_replays: 1,
            ..POLICY
        };
        let oversized = vec![10; MAX_APPS + 1];
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 9,
                    ..BINDING
                },
                ..restrictive
            }),
            Some(Policy {
                allowed_exclusions: &[],
                ..restrictive
            }),
            Some(Policy {
                allowed_exclusions: &[0],
                ..restrictive
            }),
            Some(Policy {
                allowed_exclusions: &[10, 10],
                ..restrictive
            }),
            Some(Policy {
                allowed_exclusions: &oversized,
                ..restrictive
            }),
            Some(Policy {
                max_exclusions: 0,
                ..restrictive
            }),
            Some(Policy {
                max_exclusions: MAX_EXCLUSIONS + 1,
                ..restrictive
            }),
            Some(Policy {
                max_age_secs: 0,
                ..restrictive
            }),
            Some(Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..restrictive
            }),
            Some(Policy {
                max_replays: 0,
                ..restrictive
            }),
            Some(Policy {
                max_replays: MAX_REPLAYS + 1,
                ..restrictive
            }),
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, REQUEST, 100, authorized),
                Err(InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Some(restrictive),
            ..LIVE
        };
        for now in [0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(tight, REQUEST, now, authorized), Err(InvalidClock));
        }
        assert!(g.held_floor == guard().held_floor);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.check(LIVE, REQUEST, 1, authorized), Err(Replay));

        // Both sets were valid subsets of the initial ceiling. Once the
        // first is held, the second must not lower caps or evict the key.
        let narrow = Policy {
            allowed_exclusions: &[10, 30],
            ..POLICY
        };
        let live = Live {
            policy: Some(narrow),
            ..LIVE
        };
        assert_eq!(g.check(live, REQUEST, 2, authorized), Err(Replay));
        assert_eq!(g.check(tight, REQUEST, 100, authorized), Err(InvalidPolicy));
        assert!(g.held_floor == Floor::compile(BINDING, narrow, None).unwrap());
        assert_eq!(g.last_now, 2);
        assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Err(Replay));
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_after_a_denied_write() {
        let mut g = guard();
        let tight = Policy {
            allowed_exclusions: &[10, 20, 40],
            max_exclusions: 1,
            max_age_secs: 5,
            max_replays: 1,
            ..POLICY
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        let both = Request {
            excluded_app_ids: &[10, 20],
            ..REQUEST
        };
        assert_eq!(g.check(live, both, 0, authorized), Err(Capacity));
        assert_eq!(g.check(LIVE, both, 0, authorized), Err(Capacity));
        for id in [30, 40] {
            let denied = Request {
                excluded_app_ids: &[id],
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, denied, 0, authorized), Err(InvalidExclusion));
        }
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(()));
        let second = Request {
            operation_sha256: [2; 32],
            issued_at: 1,
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, second, 1, authorized), Err(Capacity));
        assert_eq!(g.check(LIVE, REQUEST, 5, authorized), Err(InvalidEvidence));
        assert_eq!(g.check(LIVE, second, 5, authorized), Ok(()));

        let closed = Policy {
            allow_exclusions: false,
            ..POLICY
        };
        let live = Live {
            policy: Some(closed),
            ..LIVE
        };
        let third = Request {
            operation_sha256: [3; 32],
            issued_at: 6,
            ..REQUEST
        };
        assert_eq!(g.check(live, third, 6, authorized), Err(Forbidden));
        assert_eq!(g.check(LIVE, third, 6, authorized), Err(Forbidden));
        let clear = Request {
            excluded_app_ids: &[],
            ..third
        };
        assert_eq!(g.check(LIVE, clear, 6, authorized), Ok(()));
    }

    #[test]
    fn replay_keys_expire_independently_from_their_original_issuance() {
        let mut g = guard();
        for bad in [
            Request {
                operation_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                issued_at: -1,
                ..REQUEST
            },
            Request {
                issued_at: 2,
                ..REQUEST
            },
        ] {
            assert_eq!(g.check(LIVE, bad, 1, authorized), Err(InvalidEvidence));
        }
        assert!(g.seen.is_empty());
        let second = Request {
            operation_sha256: [2; 32],
            issued_at: 1,
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, REQUEST, 1, authorized), Ok(()));
        assert_eq!(g.check(LIVE, second, 1, authorized), Ok(()));
        assert_eq!(g.check(LIVE, REQUEST, 59, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, REQUEST, 60, authorized), Err(InvalidEvidence));
        assert_eq!(g.seen.len(), 1);
        assert_eq!(g.check(LIVE, second, 60, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, second, 61, authorized), Err(InvalidEvidence));
        assert!(g.seen.is_empty());
    }
}

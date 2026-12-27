//! Additional admission for tenant-bound service accounts. Serialize issuance
//! and use through one guard per tenant. The caller authenticates service
//! credentials, resolves live state independently, and persists terminal
//! decisions and audit across restarts. Never reuse service IDs or fall back
//! to another login method. Map all internal refusals to one external denial.
#![forbid(unsafe_code)]

use crate::roles::ALL_PERMISSIONS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{hash_map::Entry, BTreeSet, HashMap};

pub use setjoin_authz::api_token_scope_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
pub const MAX_TTL_SECS: i64 = 365 * 86_400;
pub const MAX_ACCOUNTS_PER_TENANT: usize = 1024;
const WRITERS: [&str; 2] = ["identity.write", "security.write"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidScopes,
    InvalidTtl,
    InvalidTime,
    AlreadyIssued,
    Capacity,
    Disabled,
    Revoked,
    Expired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub service_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    /// Confirmed current service account in this tenant.
    Active,
    Ineligible,
    Disabled,
    Revoked,
    Expired,
}

/// Trusted account evidence. Report terminal status even if other fields
/// are unavailable. The ceiling is the complete live allowlist for this ID.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub status: Status,
    pub interactive_password_enabled: bool,
    pub scope_ceiling: &'a [&'a str],
}

/// The original request and the exact proposed grant, in any order.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding,
    pub requested_scopes: &'a [&'a str],
    pub granted_scopes: &'a [&'a str],
    pub ttl_secs: i64,
}

/// Resolve required scopes from the route and target, never the caller.
#[derive(Clone, Copy)]
pub enum Login<'a> {
    ServiceToken {
        requested_scopes: &'a [&'a str],
    },
    InteractivePassword,
    /// A status update without an authenticated request.
    Unavailable,
}

// Catalog positions are process-local. Unknown or unclassified permissions
// cannot acquire a class from a prefix alone.
#[derive(Clone, Copy)]
struct Scopes(u64);

impl Scopes {
    fn parse(names: &[&str], limit: usize) -> Result<Self, Denial> {
        if names.is_empty() || names.len() > limit {
            return Err(Denial::InvalidScopes);
        }
        let mut bits = 0;
        let mut class = None;
        for &name in names {
            if name.len() > MAX_SCOPE_BYTES || name.contains('*') {
                return Err(Denial::InvalidScopes);
            }
            let index = ALL_PERMISSIONS
                .iter()
                .position(|&known| known == name)
                .and_then(|i| u32::try_from(i).ok())
                .ok_or(Denial::InvalidScopes)?;
            let bit = 1u64.checked_shl(index).ok_or(Denial::InvalidScopes)?;
            const AUDIT: u8 = 0b001;
            const SECURITY: u8 = 0b010;
            const SYSTEM: u8 = 0b100;
            let mask = match name {
                "audit.read" | "audit.export" | "mam.read" => AUDIT,
                "users.suspend"
                | "users.password_reset"
                | "security.write"
                | "mail.security"
                | "identity.write"
                | "mam.write"
                | "compliance.write"
                | "access.policy_read"
                | "access.policy_write"
                | "approvals.view"
                | "approvals.manage"
                | "sharing.read"
                | "sharing.manage" => SECURITY,
                "users.create"
                | "users.delete"
                | "domains.read"
                | "domains.write"
                | "queue.read"
                | "queue.write"
                | "backup.read"
                | "backup.write"
                | "system.config"
                | "system.upgrade"
                | "mail.pipeline"
                | "mail.offline_policy"
                | "reports.read" => SYSTEM,
                "users.read" => SYSTEM | SECURITY | AUDIT,
                "compliance.read" => SECURITY | AUDIT,
                _ => return Err(Denial::InvalidScopes),
            };
            let next_class = class.map_or(mask, |prior| prior & mask);
            if bits & bit != 0 || next_class == 0 {
                return Err(Denial::InvalidScopes);
            }
            bits |= bit;
            class = Some(next_class);
        }
        Ok(Self(bits))
    }

    fn require_subset(self, ceiling: Self) -> Result<(), Denial> {
        if self.0.count_ones() > ceiling.0.count_ones() || self.0 & ceiling.0 != self.0 {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        granted: &[&str],
        allowed: impl Fn(&str) -> bool,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        // A second role can make an OU-only permission appear unconfined.
        // Prove reach separately for the writer and every delegated scope.
        let single_domain = self.admin_scope == Some(tenant) && self.roles == 1;
        let holds = |key: &str| allowed(key) && (single_domain || global_any(&[key]));
        if !WRITERS.into_iter().any(holds) || !granted.iter().copied().all(holds) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Window {
    scopes: Scopes,
    expires_at: i64,
    last_seen: i64,
}

enum State {
    Active(Window),
    Terminal(Denial),
}

struct Record {
    generation: Generation,
    state: State,
}

pub struct ServiceAccountScopesGuard {
    tenant_id: i64,
    max_ttl_secs: i64,
    max_scopes: usize,
    records: HashMap<i64, Record>,
}

impl ServiceAccountScopesGuard {
    pub fn new(tenant_id: i64, max_ttl_secs: i64, max_scopes: usize) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&max_ttl_secs)
            || !(1..=MAX_SCOPES).contains(&max_scopes)
        {
            return Err(Denial::InvalidPolicy);
        }
        // Reserve tombstones too. Terminal observations never allocate or
        // evict an earlier decision. A full tenant admits no further IDs.
        let mut records = HashMap::new();
        records
            .try_reserve(MAX_ACCOUNTS_PER_TENANT)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            tenant_id,
            max_ttl_secs,
            max_scopes,
            records,
        })
    }

    /// Record authoritative terminal lifecycle status without a clock.
    /// Binding is verified before reading or writing any terminal state.
    pub fn observe_status(&mut self, binding: Binding, live: Snapshot<'_>) -> Result<(), Denial> {
        let _ = self.observe(binding, live, i64::MIN)?;
        Ok(())
    }

    // This binding-only lookup must precede all fallible non-terminal checks.
    fn observe(
        &mut self,
        binding: Binding,
        live: Snapshot<'_>,
        now: i64,
    ) -> Result<Option<&mut Window>, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.service_id <= 0
            || binding.generation == Generation(0)
            || binding != live.binding
        {
            return Err(Denial::Forbidden);
        }
        let terminal = match live.status {
            Status::Disabled => Some(Denial::Disabled),
            Status::Revoked => Some(Denial::Revoked),
            Status::Expired => Some(Denial::Expired),
            Status::Active | Status::Ineligible => None,
        };
        let full = self.records.len() >= MAX_ACCOUNTS_PER_TENANT;
        let record = match self.records.entry(binding.service_id) {
            Entry::Vacant(slot) => {
                if full {
                    return Err(Denial::Capacity);
                }
                let Some(reason) = terminal else {
                    return Ok(None);
                };
                slot.insert(Record {
                    generation: binding.generation,
                    state: State::Terminal(reason),
                });
                return Err(reason);
            }
            Entry::Occupied(slot) => slot.into_mut(),
        };
        if record.generation != binding.generation {
            return Err(Denial::Forbidden);
        }
        if let State::Active(window) = &record.state {
            if let Some(reason) = terminal {
                record.state = State::Terminal(reason);
            } else if now >= window.expires_at {
                record.state = State::Terminal(Denial::Expired);
            }
        }
        match &mut record.state {
            State::Terminal(reason) => Err(*reason),
            State::Active(window) => Ok(Some(window)),
        }
    }

    /// Issue once, with fresh sealed principals from the same session.
    /// Times are Unix seconds. The returned deadline is exclusive.
    pub fn grant(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        grant: Grant<'_>,
        live: Snapshot<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.issue(grant, live, now, || {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                grant.binding.tenant_id,
                grant.granted_scopes,
                |key| admin.require_permission(key).is_ok(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn issue(
        &mut self,
        grant: Grant<'_>,
        live: Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        let existing = self.observe(grant.binding, live, now)?.is_some();
        if !(1..=self.max_ttl_secs).contains(&grant.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now.checked_add(grant.ttl_secs).ok_or(Denial::InvalidTime)?;
        let ceiling = live.ceiling(self.max_scopes)?;
        let requested = Scopes::parse(grant.requested_scopes, self.max_scopes)?;
        let granted = Scopes::parse(grant.granted_scopes, self.max_scopes)?;
        granted.require_subset(requested)?;
        granted.require_subset(ceiling)?;
        authorize()?;
        if existing {
            return Err(Denial::AlreadyIssued);
        }
        self.records.insert(
            grant.binding.service_id,
            Record {
                generation: grant.binding.generation,
                state: State::Active(Window {
                    scopes: granted,
                    expires_at,
                    last_seen: now,
                }),
            },
        );
        Ok(expires_at)
    }

    /// Check one independently authenticated service request. Deliver terminal
    /// events immediately with `Login::Unavailable` if there is no request.
    pub fn check(
        &mut self,
        binding: Binding,
        live: Snapshot<'_>,
        login: Login<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let limit = self.max_scopes;
        let window = self.observe(binding, live, now)?.ok_or(Denial::Forbidden)?;
        // last_seen starts at the nonnegative issue time and never decreases.
        if now < window.last_seen {
            return Err(Denial::InvalidTime);
        }
        let Login::ServiceToken { requested_scopes } = login else {
            return Err(Denial::Forbidden);
        };
        window.scopes.require_subset(live.ceiling(limit)?)?;
        Scopes::parse(requested_scopes, limit)?.require_subset(window.scopes)?;
        window.last_seen = now;
        Ok(())
    }
}

impl Snapshot<'_> {
    fn ceiling(self, limit: usize) -> Result<Scopes, Denial> {
        if !matches!(self.status, Status::Active) || self.interactive_password_enabled {
            return Err(Denial::Forbidden);
        }
        Scopes::parse(self.scope_ceiling, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        service_id: 9,
        generation: Generation(2),
    };
    const SCOPES: &[&str] = &["mam.write", "sharing.read"];
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        status: Status::Active,
        interactive_password_enabled: false,
        scope_ceiling: SCOPES,
    };
    const GRANT: Grant<'static> = Grant {
        binding: BINDING,
        requested_scopes: SCOPES,
        granted_scopes: SCOPES,
        ttl_secs: 60,
    };
    const LOGIN: Login<'static> = Login::ServiceToken {
        requested_scopes: SCOPES,
    };

    fn guard() -> ServiceAccountScopesGuard {
        ServiceAccountScopesGuard::new(7, 60, 2).unwrap()
    }

    fn issued() -> ServiceAccountScopesGuard {
        let mut g = guard();
        assert_eq!(g.issue(GRANT, LIVE, 10, || Ok(())), Ok(70));
        g
    }

    fn writer() -> Writer<'static> {
        let session = (ActorId::new(4).unwrap(), Generation(3));
        Writer {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: None,
        }
    }

    #[test]
    fn direct_same_tenant_session_required_before_permission_lookup() {
        let w = writer();
        let zero = (w.user.0, Generation(0));
        for invalid in [
            Writer { domain: None, ..w },
            Writer {
                domain: Some(8),
                ..w
            },
            Writer { guest: true, ..w },
            Writer {
                impersonated: true,
                ..w
            },
            Writer { agent: true, ..w },
            Writer {
                admin: (ActorId::new(5).unwrap(), w.user.1),
                ..w
            },
            Writer {
                admin: (w.user.0, Generation(1)),
                ..w
            },
            Writer {
                user: zero,
                admin: zero,
                ..w
            },
            Writer {
                admin_scope: Some(8),
                ..w
            },
            Writer {
                unconfined: false,
                ..w
            },
            Writer { roles: 0, ..w },
        ] {
            assert_eq!(
                invalid.authorize(
                    7,
                    SCOPES,
                    |_| panic!("permission lookup"),
                    |_| panic!("global lookup")
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_writer_class_and_per_permission_reach() {
        let has = |w: &Writer<'_>, permission: &str, global: &[&str]| {
            w.authorize(
                7,
                SCOPES,
                |key| key == permission || SCOPES.contains(&key),
                |keys| keys.iter().any(|key| global.contains(key)),
            )
            .is_ok()
        };
        for permission in ["identity.write", "security.write"] {
            assert!(has(&writer(), permission, &[]));
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["audit".into()]),
                BTreeSet::from(["system".into()]),
                BTreeSet::from(["Security".into()]),
                BTreeSet::from(["security".into(), "audit".into()]),
                BTreeSet::from(["security".into()]),
            ] {
                let w = Writer {
                    enforced_classes: Some(&classes),
                    ..writer()
                };
                assert_eq!(
                    has(&w, permission, &[]),
                    classes == BTreeSet::from(["security".into()])
                );
            }
            for w in [
                Writer {
                    roles: 2,
                    ..writer()
                },
                Writer {
                    admin_scope: None,
                    ..writer()
                },
            ] {
                assert!(!has(&w, permission, SCOPES));
                assert!(!has(&w, permission, &[permission, "mam.write"]));
                assert!(has(
                    &w,
                    permission,
                    &[permission, "mam.write", "sharing.read"]
                ));
            }
        }
        for key in [
            "*",
            "identity.*",
            "Identity.write",
            "security.write.more",
            "users.create",
        ] {
            assert!(!has(&writer(), key, &[]));
        }
        assert_eq!(
            writer().authorize(7, SCOPES, |key| key == "identity.write", |_| true),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn exact_catalog_and_single_class_at_every_boundary() {
        for names in [
            &["audit.read", "audit.export", "mam.read"][..],
            &["users.read", "system.config"],
            &[
                "identity.write",
                "security.write",
                "compliance.read",
                "access.policy_read",
                "approvals.view",
                "mam.write",
                "sharing.read",
            ],
        ] {
            assert!(Scopes::parse(names, MAX_SCOPES).is_ok());
        }
        let oversized = "x".repeat(MAX_SCOPE_BYTES + 1);
        for names in [
            &[][..],
            &[""],
            &["*"],
            &["mam.*"],
            &["m*am.read"],
            &["mam.read*"],
            &["mam.READ"],
            &["mam.unknown"],
            &["roles.manage"],
            &["users.impersonate"],
            &["mam.read\n"],
            &["mam.read\u{115f}"],
            &["mam.read\u{fe00}"],
            &[&oversized],
            &["mam.read", "mam.read"],
            &["audit.read", "users.read", "system.config"],
            &["mam.read", "sharing.read"],
            &["users.password_reset", "system.config"],
            &["users.suspend", "users.create"],
            &["system.config", "sharing.read"],
            &["mam.read", "mam.write", "sharing.read"],
        ] {
            let mut g = guard();
            let bad = Snapshot {
                scope_ceiling: names,
                ..LIVE
            };
            for (request, live) in [
                (
                    Grant {
                        requested_scopes: names,
                        ..GRANT
                    },
                    LIVE,
                ),
                (
                    Grant {
                        granted_scopes: names,
                        ..GRANT
                    },
                    LIVE,
                ),
                (GRANT, bad),
            ] {
                assert_eq!(
                    g.issue(request, live, 10, || panic!("lookup")),
                    Err(Denial::InvalidScopes)
                );
            }
            assert!(g.records.is_empty());
            let mut g = issued();
            assert_eq!(g.check(BINDING, bad, LOGIN, 20), Err(Denial::InvalidScopes));
            assert_eq!(
                g.check(
                    BINDING,
                    LIVE,
                    Login::ServiceToken {
                        requested_scopes: names
                    },
                    20
                ),
                Err(Denial::InvalidScopes)
            );
            assert_eq!(g.check(BINDING, LIVE, LOGIN, 11), Ok(()));
        }
    }

    #[test]
    fn equality_narrowing_and_exact_membership_both_ways() {
        let one = &["mam.write"][..];
        let other = &["sharing.manage", "sharing.read"][..];
        let mut g = guard();
        for (request, live) in [
            (
                Grant {
                    requested_scopes: one,
                    ..GRANT
                },
                LIVE,
            ),
            (
                Grant {
                    requested_scopes: other,
                    ..GRANT
                },
                LIVE,
            ),
            (
                GRANT,
                Snapshot {
                    scope_ceiling: other,
                    ..LIVE
                },
            ),
            (
                GRANT,
                Snapshot {
                    scope_ceiling: one,
                    ..LIVE
                },
            ),
        ] {
            assert_eq!(
                g.issue(request, live, 10, || panic!("lookup")),
                Err(Denial::Forbidden)
            );
        }
        let narrow = Grant {
            granted_scopes: one,
            ..GRANT
        };
        assert_eq!(g.issue(narrow, LIVE, 10, || Ok(())), Ok(70));
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 12), Err(Denial::Forbidden));
        assert_eq!(
            g.check(
                BINDING,
                LIVE,
                Login::ServiceToken {
                    requested_scopes: one
                },
                12
            ),
            Ok(())
        );

        let mut g = issued();
        for names in [one, SCOPES, &["sharing.read", "mam.write"]] {
            assert_eq!(
                g.check(
                    BINDING,
                    LIVE,
                    Login::ServiceToken {
                        requested_scopes: names
                    },
                    12
                ),
                Ok(())
            );
        }
        assert_eq!(
            g.check(
                BINDING,
                LIVE,
                Login::ServiceToken {
                    requested_scopes: other
                },
                12
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.check(
                BINDING,
                Snapshot {
                    scope_ceiling: one,
                    ..LIVE
                },
                LOGIN,
                12
            ),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn no_interactive_password_or_ineligible_account() {
        let mut g = guard();
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 10), Err(Denial::Forbidden));
        for live in [
            Snapshot {
                interactive_password_enabled: true,
                ..LIVE
            },
            Snapshot {
                status: Status::Ineligible,
                ..LIVE
            },
        ] {
            assert_eq!(
                g.issue(GRANT, live, 10, || panic!("lookup")),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                issued().check(BINDING, live, LOGIN, 10),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            g.issue(GRANT, LIVE, 10, || Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert!(g.records.is_empty());
        assert_eq!(
            issued().check(BINDING, LIVE, Login::InteractivePassword, 10),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn limits_and_time_fail_before_authorization_or_insertion() {
        for (tenant, ttl, count) in [
            (0, 1, 1),
            (-1, 1, 1),
            (7, 0, 1),
            (7, -1, 1),
            (7, MAX_TTL_SECS + 1, 1),
            (7, 1, 0),
            (7, 1, MAX_SCOPES + 1),
        ] {
            assert!(matches!(
                ServiceAccountScopesGuard::new(tenant, ttl, count),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(ServiceAccountScopesGuard::new(7, MAX_TTL_SECS, MAX_SCOPES).is_ok());
        let mut g = guard();
        for ttl_secs in [-1, 0, 61, i64::MAX] {
            assert_eq!(
                g.issue(Grant { ttl_secs, ..GRANT }, LIVE, 10, || panic!("lookup")),
                Err(Denial::InvalidTtl)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.issue(GRANT, LIVE, now, || panic!("lookup")),
                Err(Denial::InvalidTime)
            );
        }
        assert!(g.records.is_empty());
        assert_eq!(g.issue(GRANT, LIVE, 10, || Ok(())), Ok(70));
        assert_eq!(
            g.issue(GRANT, LIVE, 30, || Ok(())),
            Err(Denial::AlreadyIssued)
        );
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 9), Err(Denial::InvalidTime));
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 69), Ok(()));
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 68), Err(Denial::InvalidTime));
        let ineligible = Snapshot {
            status: Status::Ineligible,
            ..LIVE
        };
        assert_eq!(
            g.check(BINDING, ineligible, Login::InteractivePassword, 70),
            Err(Denial::Expired)
        );
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 69), Err(Denial::Expired));
        assert_eq!(
            g.check(
                BINDING,
                Snapshot {
                    status: Status::Revoked,
                    ..LIVE
                },
                LOGIN,
                -1
            ),
            Err(Denial::Expired)
        );
    }

    const TERMINALS: [(Status, Denial); 3] = [
        (Status::Disabled, Denial::Disabled),
        (Status::Revoked, Denial::Revoked),
        (Status::Expired, Denial::Expired),
    ];

    #[test]
    fn first_terminal_wins_even_before_issue_or_with_unusable_evidence() {
        for (status, reason) in TERMINALS {
            let bad = Snapshot {
                status,
                interactive_password_enabled: true,
                scope_ceiling: &[],
                ..LIVE
            };
            for via_grant in [false, true] {
                for mut g in [guard(), issued()] {
                    let first = if via_grant {
                        let malformed = Grant {
                            ttl_secs: 0,
                            ..GRANT
                        };
                        g.issue(malformed, bad, -1, || panic!("lookup")).map(|_| ())
                    } else {
                        g.check(BINDING, bad, Login::InteractivePassword, -1)
                    };
                    assert_eq!(first, Err(reason));
                    for (later, _) in TERMINALS {
                        let next = Snapshot {
                            status: later,
                            ..LIVE
                        };
                        assert_eq!(g.check(BINDING, next, LOGIN, i64::MAX), Err(reason));
                    }
                    assert_eq!(g.check(BINDING, LIVE, LOGIN, -1), Err(reason));
                    assert_eq!(g.check(BINDING, LIVE, LOGIN, 10), Err(reason));
                    assert_eq!(g.issue(GRANT, LIVE, -1, || panic!("lookup")), Err(reason));
                }
            }
        }
    }

    #[test]
    fn invalid_binding_cannot_reserve_an_id_or_install_a_tombstone() {
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                service_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let live = Snapshot { binding, ..LIVE };
            let grant = Grant { binding, ..GRANT };
            assert_eq!(
                g.issue(grant, live, 10, || panic!("lookup")),
                Err(Denial::Forbidden)
            );
            let revoked = Snapshot {
                status: Status::Revoked,
                ..live
            };
            assert_eq!(
                g.check(binding, revoked, Login::Unavailable, -1),
                Err(Denial::Forbidden)
            );
        }
        let foreign = Snapshot {
            binding: Binding {
                service_id: 10,
                ..BINDING
            },
            status: Status::Disabled,
            ..LIVE
        };
        assert_eq!(
            g.check(BINDING, foreign, Login::Unavailable, -1),
            Err(Denial::Forbidden)
        );
        assert!(g.records.is_empty());
    }

    #[test]
    fn binding_precedes_terminal_reads_and_writes() {
        let revoked = Snapshot {
            status: Status::Revoked,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                service_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = issued();
            let foreign = Snapshot { binding, ..revoked };
            assert_eq!(g.check(BINDING, foreign, LOGIN, 70), Err(Denial::Forbidden));
            assert_eq!(g.check(binding, foreign, LOGIN, 70), Err(Denial::Forbidden));
            assert_eq!(g.check(BINDING, LIVE, LOGIN, 10), Ok(()));
            assert_eq!(g.check(BINDING, revoked, LOGIN, 10), Err(Denial::Revoked));
            assert_eq!(g.check(binding, foreign, LOGIN, -1), Err(Denial::Forbidden));
            assert_eq!(g.check(binding, revoked, LOGIN, -1), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn capacity_never_evicts_or_blocks_retirement_of_an_existing_account() {
        let mut g = issued();
        for n in 1..MAX_ACCOUNTS_PER_TENANT {
            let binding = Binding {
                service_id: 9 + i64::try_from(n).unwrap(),
                ..BINDING
            };
            let live = Snapshot {
                binding,
                status: Status::Disabled,
                ..LIVE
            };
            assert_eq!(g.check(binding, live, LOGIN, -1), Err(Denial::Disabled));
        }
        let binding = Binding {
            service_id: 1,
            ..BINDING
        };
        assert_eq!(
            g.issue(
                Grant { binding, ..GRANT },
                Snapshot { binding, ..LIVE },
                10,
                || panic!("lookup")
            ),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.check(
                BINDING,
                Snapshot {
                    status: Status::Disabled,
                    ..LIVE
                },
                LOGIN,
                -1
            ),
            Err(Denial::Disabled)
        );
        assert_eq!(g.check(BINDING, LIVE, LOGIN, 11), Err(Denial::Disabled));
        let mut other = ServiceAccountScopesGuard::new(8, 60, 2).unwrap();
        let binding = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let live = Snapshot { binding, ..LIVE };
        assert_eq!(
            other.issue(Grant { binding, ..GRANT }, live, 10, || Ok(())),
            Ok(70)
        );
        assert_eq!(
            other.check(binding, live, Login::Unavailable, 11),
            Err(Denial::Forbidden)
        );
        assert_eq!(other.check(binding, live, LOGIN, 11), Ok(()));
    }
}

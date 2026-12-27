//! RFC 2696 admission for one authenticated bind generation. Serialize all
//! sessions of the same binding through one guard. Recheck directory visibility
//! and aggregate row limits separately. Discard the guard on loss of authority.
//!
//! Use the host's `ldap_dn_digest!` adapter (SHA-256 CtOutput) on validated
//! server inputs. Never reconstruct state from a continuation. Keep identity,
//! search data, cookies and their digests out of diagnostics and wire errors.
#![forbid(unsafe_code)]

pub use crate::ldap_filter_ast_depth_guard::{Authority, Binding, DnDigest, Evidence};
pub use crate::search_page_cap_guard::{MAX_PAGES, MAX_PAGE_SIZE, MAX_TTL_SECONDS};
use std::collections::BTreeSet;
use Denial::*;

/// Includes spent pins so a live cookie cannot be reissued after consumption.
pub const MAX_COOKIES: usize = crate::ldap_paged_cookie_cap_guard::MAX_ACTIVE_PER_USER * MAX_PAGES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub min_page_size: i64,
    pub max_page_size: i64,
    pub max_pages: usize,
    pub max_cookies: usize,
    pub ttl_seconds: u64,
}

impl Policy {
    pub const CEILING: Self = Self {
        min_page_size: 1,
        max_page_size: MAX_PAGE_SIZE,
        max_pages: MAX_PAGES,
        max_cookies: MAX_COOKIES,
        ttl_seconds: MAX_TTL_SECONDS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.min_page_size < ceiling.min_page_size
            || self.max_page_size > ceiling.max_page_size
            || self.min_page_size > self.max_page_size
            || !(1..=ceiling.max_pages).contains(&self.max_pages)
            || !(1..=ceiling.max_cookies).contains(&self.max_cookies)
            || !(1..=ceiling.ttl_seconds).contains(&self.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, other: Self) -> Result<Self, Denial> {
        let floor = Self {
            min_page_size: self.min_page_size.max(other.min_page_size),
            max_page_size: self.max_page_size.min(other.max_page_size),
            max_pages: self.max_pages.min(other.max_pages),
            max_cookies: self.max_cookies.min(other.max_cookies),
            ttl_seconds: self.ttl_seconds.min(other.ttl_seconds),
        };
        floor.validate(Self::CEILING)?;
        Ok(floor)
    }
}

/// Trusted lifecycle and policy snapshot. A wire abandon is never evidence
/// of a bind-wide abort.
pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub evidence: Evidence,
    pub quarantined: bool,
    pub policy: Policy,
}

/// Use a unique server session ID and hash the canonical base and filter.
/// Include scope, projection, ABP and every other invariant in the filter hash.
pub struct Query<D> {
    pub session_id: u64,
    pub base_dn_hash: D,
    pub filter_hash: D,
    pub page_size: i64,
}

pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub query: Query<D>,
    /// None only for an empty initial cookie. Hash the complete bounded value.
    pub cookie_digest: Option<D>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub number: usize,
    pub page_size: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Aborted,
    Revoked,
    AccessDenied,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidSize,
    InvalidCookie,
    Replay,
    LimitExceeded,
    Capacity,
    Unavailable,
}

// Private in admin-identity. A parity test checks the full catalog.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy)]
struct Admin<'a> {
    id: i64,
    generation: u64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Actor<'a> {
    id: i64,
    generation: u64,
    domain: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            generation: user.generation().0,
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: admin.generation().0,
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }
}

impl Actor<'_> {
    fn require_direct_user(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        if self.id <= 0
            || !self.direct
            || self.domain != Some(tenant)
            || self.generation == 0
            || self.generation != generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let classes = admin.classes.ok_or(AccessDenied)?;
        let class = classes.first().ok_or(AccessDenied)?;
        if admin.id != self.id
            || admin.generation != generation
            // No global fallback. A second role could splice an unrestricted
            // assignment onto an OU-only users.read grant.
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || classes.len() != 1
            || admin.permissions.len() > PERM_CLASSES.len()
            || !admin.permissions.contains("users.read")
            || admin.permissions.contains("users.impersonate")
            || !admin.permissions.iter().all(|key| {
                PERM_CLASSES.iter().any(|&(name, allowed)| {
                    name == key && allowed.contains(&class.as_str())
                })
            })
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

struct Cookie<D> {
    digest: D,
    query: Query<D>,
    started: i64,
    pages: usize,
    spent: bool,
}

pub struct LdapPagedCookieBindGuard<D: DnDigest> {
    binding: Binding<D>,
    user_id: i64,
    administrative: bool,
    terminal: Option<Denial>,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    cookies: Vec<Cookie<D>>,
}

impl<D: DnDigest> LdapPagedCookieBindGuard<D> {
    pub fn new(
        binding: Binding<D>,
        authority: Authority<'_>,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), ceiling)
    }

    fn bind(binding: Binding<D>, actor: Actor<'_>, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == 0 || binding.bind_dn_hash == D::zero() {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        ceiling.validate(Policy::CEILING)?;
        Ok(Self {
            binding,
            user_id: actor.id,
            administrative: actor.admin.is_some(),
            terminal: None,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            cookies: Vec::new(),
        })
    }

    /// Accept trusted events even without a user, policy or clock. An abort
    /// dominates both simultaneous and previously observed revocation.
    pub fn observe(&mut self, binding: &Binding<D>, evidence: Evidence) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(BindingMismatch);
        }
        if evidence.aborted {
            self.terminal = Some(Aborted);
        } else if evidence.revoked && self.terminal.is_none() {
            self.terminal = Some(Revoked);
        }
        if let Some(reason) = self.terminal {
            self.cookies.clear();
            return Err(reason);
        }
        Ok(())
    }

    /// Atomically spend the request cookie and reserve an optional successor
    /// before releasing a page. Supply only fresh, globally unique server
    /// cookie digests as successors. Use None for a final page or abandon.
    /// A successful abandon returns None and authorizes no directory read.
    pub fn admit(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        authority: Option<Authority<'_>>,
        next_cookie_digest: Option<D>,
        now: i64,
    ) -> Result<Option<Page>, Denial> {
        self.admit_as(
            request,
            live,
            || authority.map(Actor::from),
            next_cookie_digest,
            now,
        )
    }

    fn admit_as<'a>(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        actor: impl FnOnce() -> Option<Actor<'a>>,
        successor: Option<D>,
        now: i64,
    ) -> Result<Option<Page>, Denial> {
        if request.binding != &self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        let actor = actor().ok_or(AccessDenied)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.user_id || actor.admin.is_some() != self.administrative {
            return Err(AccessDenied);
        }
        if live.quarantined {
            return Err(Quarantined);
        }
        self.refresh(live.policy, now)?;
        self.advance(request.query, request.cookie_digest, successor, now)
    }

    fn refresh(&mut self, policy: Policy, now: i64) -> Result<(), Denial> {
        policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(policy)?;
        let ttl = i64::try_from(floor.ttl_seconds).map_err(|_| InvalidPolicy)?;
        if now < 0 || now < self.last_now || now.checked_add(ttl).is_none() {
            return Err(InvalidClock);
        }
        let cutoff = now.checked_sub(ttl).ok_or(InvalidClock)?;

        // Trusted limits apply even if the wire request subsequently fails.
        // All pages share the start time, so rotation cannot renew the TTL.
        self.held_floor = floor;
        self.last_now = now;
        self.cookies.retain(|entry| entry.started > cutoff);
        Ok(())
    }

    // Compare every retained CtOutput, including spent pins, regardless of
    // the position of the matching cookie.
    fn lookup(&self, digest: &D) -> Option<usize> {
        let mut found = None;
        for (index, entry) in self.cookies.iter().enumerate() {
            if entry.digest == *digest {
                found = Some(index);
            }
        }
        found
    }

    fn advance(
        &mut self,
        query: Query<D>,
        previous: Option<D>,
        successor: Option<D>,
        now: i64,
    ) -> Result<Option<Page>, Denial> {
        let zero = D::zero();
        if query.session_id == 0 || query.base_dn_hash == zero || query.filter_hash == zero {
            return Err(InvalidBinding);
        }
        let floor = self.held_floor;
        let abandon = query.page_size == 0;
        if abandon {
            if previous.is_none() || successor.is_some() {
                return Err(InvalidSize);
            }
        } else if !(floor.min_page_size..=floor.max_page_size).contains(&query.page_size) {
            return Err(InvalidSize);
        }

        let (current, started, pages) = if let Some(pin) = previous {
            if pin == zero {
                return Err(InvalidCookie);
            }
            let index = self.lookup(&pin).ok_or(InvalidCookie)?;
            let entry = self.cookies.get_mut(index).ok_or(InvalidCookie)?;
            let saved = &entry.query;
            if saved.session_id != query.session_id
                || !((saved.base_dn_hash == query.base_dn_hash)
                    & (saved.filter_hash == query.filter_hash))
                || (!abandon && saved.page_size != query.page_size)
            {
                return Err(InvalidCookie);
            }
            if entry.spent {
                return Err(Replay);
            }
            if abandon {
                entry.spent = true;
                return Ok(None);
            }
            (Some(index), entry.started, entry.pages)
        } else {
            (None, now, 0)
        };
        let number = pages.checked_add(1).ok_or(LimitExceeded)?;
        if number > floor.max_pages || (number == floor.max_pages && successor.is_some()) {
            return Err(LimitExceeded);
        }
        let page_size = usize::try_from(query.page_size).map_err(|_| InvalidSize)?;

        // Authenticate the continuation before checking available capacity.
        // A collision or failed reservation must not spend the current pin.
        if let Some(next) = &successor {
            if *next == zero || self.lookup(next).is_some() {
                return Err(InvalidCookie);
            }
            if self.cookies.len() >= floor.max_cookies {
                return Err(Capacity);
            }
            self.cookies.try_reserve(1).map_err(|_| Unavailable)?;
        }
        if let Some(index) = current {
            self.cookies.get_mut(index).ok_or(InvalidCookie)?.spent = true;
        }
        if let Some(digest) = successor {
            self.cookies.push(Cookie {
                digest,
                query,
                started,
                pages: number,
                spent: false,
            });
        }
        Ok(Some(Page { number, page_size }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only stand-ins for the host's opaque CtOutput values.
    #[derive(PartialEq, Eq)]
    struct Pin(u8);

    impl DnDigest for Pin {
        fn digest(bytes: &[u8]) -> Self {
            Self(bytes.first().copied().unwrap_or_default())
        }

        fn zero() -> Self {
            Self(0)
        }
    }

    type Guard = LdapPagedCookieBindGuard<Pin>;
    const BINDING: Binding<Pin> = Binding {
        tenant_id: 7,
        bind_dn_hash: Pin(1),
        generation: 3,
    };
    const USER: Actor<'static> = Actor {
        id: 9,
        domain: Some(7),
        generation: 3,
        direct: true,
        admin: None,
    };
    const POLICY: Policy = Policy {
        min_page_size: 1,
        max_page_size: 10,
        max_pages: 4,
        ttl_seconds: 10,
        max_cookies: 6,
    };
    const QUERY: Query<Pin> = Query {
        session_id: 11,
        base_dn_hash: Pin(2),
        filter_hash: Pin(3),
        page_size: 5,
    };

    fn guard() -> Guard {
        Guard::bind(BINDING, USER, POLICY).unwrap()
    }

    fn live() -> Live<'static, Pin> {
        Live {
            binding: &BINDING,
            evidence: Evidence::default(),
            quarantined: false,
            policy: POLICY,
        }
    }

    fn request(cookie: Option<u8>) -> Request<'static, Pin> {
        Request {
            binding: &BINDING,
            query: QUERY,
            cookie_digest: cookie.map(Pin),
        }
    }

    fn run(
        g: &mut Guard,
        prev: Option<u8>,
        next: Option<u8>,
        now: i64,
    ) -> Result<Option<Page>, Denial> {
        g.admit_as(request(prev), live(), || Some(USER), next.map(Pin), now)
    }

    fn page(number: usize) -> Result<Option<Page>, Denial> {
        Ok(Some(Page {
            number,
            page_size: 5,
        }))
    }

    #[test]
    fn malformed_bindings_and_zero_pins_are_rejected() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind(binding, USER, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        let mut g = guard();
        for query in [
            Query {
                session_id: 0,
                ..QUERY
            },
            Query {
                base_dn_hash: Pin::zero(),
                ..QUERY
            },
            Query {
                filter_hash: Pin::zero(),
                ..QUERY
            },
        ] {
            let req = Request {
                query,
                ..request(None)
            };
            assert_eq!(
                g.admit_as(req, live(), || Some(USER), Some(Pin(1)), 0),
                Err(InvalidBinding)
            );
        }
        assert_eq!(run(&mut g, None, Some(0), 0), Err(InvalidCookie));
        assert_eq!(run(&mut g, Some(0), None, 0), Err(InvalidCookie));
        assert_eq!(run(&mut g, Some(1), None, 0), Err(InvalidCookie));
        assert!(g.cookies.is_empty());
    }

    #[test]
    fn both_bindings_precede_observation_and_abort_dominates() {
        let revoked = Evidence {
            revoked: true,
            aborted: false,
        };
        let both = Evidence {
            aborted: true,
            ..revoked
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin(2),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(run(&mut g, None, Some(4), 0), page(1));
            let terminal = || Live {
                evidence: both,
                quarantined: true,
                policy: Policy {
                    max_pages: 0,
                    ..POLICY
                },
                ..live()
            };
            for expected in [Ok(()), Err(Revoked), Err(Aborted)] {
                let req = Request {
                    binding: &foreign,
                    ..request(None)
                };
                assert_eq!(
                    g.admit(req, terminal(), None, None, -1),
                    Err(BindingMismatch)
                );
                let bad = Live {
                    binding: &foreign,
                    ..terminal()
                };
                assert_eq!(
                    g.admit(request(None), bad, None, None, -1),
                    Err(BindingMismatch)
                );
                assert_eq!(g.observe(&foreign, both), Err(BindingMismatch));
                assert_eq!(g.observe(&BINDING, Evidence::default()), expected);
                if expected.is_ok() {
                    assert_eq!(g.cookies.len(), 1);
                    let event = Live {
                        evidence: revoked,
                        ..terminal()
                    };
                    assert_eq!(
                        g.admit(request(None), event, None, None, i64::MAX),
                        Err(Revoked)
                    );
                } else {
                    assert_eq!(
                        g.admit(request(None), terminal(), None, None, -1),
                        Err(Aborted)
                    );
                    assert_eq!(g.observe(&BINDING, revoked), Err(Aborted));
                }
                assert!(g.cookies.is_empty());
            }
        }
        assert_eq!(guard().observe(&BINDING, both), Err(Aborted));
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_request_checks() {
        let mut g = guard();
        assert_eq!(run(&mut g, None, Some(4), 1), page(1));
        let blocked = || Live {
            quarantined: true,
            policy: Policy {
                max_pages: 0,
                ..POLICY
            },
            ..live()
        };
        for actor in [
            Actor { id: 0, ..USER },
            Actor { id: 10, ..USER },
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                generation: 4,
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert_eq!(
                g.admit_as(request(Some(4)), blocked(), || Some(actor), None, -1),
                Err(AccessDenied)
            );
            assert_eq!(
                g.admit_as(request(Some(4)), live(), || Some(actor), None, 1),
                Err(AccessDenied)
            );
        }
        assert_eq!(
            g.admit(request(None), blocked(), None, None, -1),
            Err(AccessDenied)
        );
        assert_eq!(
            g.admit_as(request(None), blocked(), || Some(USER), None, -1),
            Err(Quarantined)
        );
        assert_eq!(run(&mut g, Some(4), None, 1), page(2));
    }

    #[test]
    fn admin_cannot_splice_roles_scopes_classes_or_change_mode() {
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        let grant = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &permissions,
        };
        fn actor(admin: Admin<'_>) -> Actor<'_> {
            Actor {
                admin: Some(admin),
                ..USER
            }
        }
        let mut g = Guard::bind(BINDING, actor(grant), POLICY).unwrap();
        assert_eq!(
            g.admit_as(
                request(None),
                live(),
                || Some(actor(grant)),
                Some(Pin(4)),
                0
            ),
            page(1)
        );
        assert_eq!(run(&mut g, Some(4), None, 1), Err(AccessDenied));
        assert_eq!(
            guard().admit_as(request(None), live(), || Some(actor(grant)), None, 0),
            Err(AccessDenied)
        );
        for bad in [
            Admin { id: 10, ..grant },
            Admin {
                generation: 4,
                ..grant
            },
            Admin {
                admin_scope: None,
                ..grant
            },
            Admin {
                admin_scope: Some(8),
                ..grant
            },
            Admin {
                unconfined: false,
                ..grant
            },
            Admin { roles: 0, ..grant },
            Admin { roles: 2, ..grant },
            Admin {
                classes: None,
                ..grant
            },
            Admin {
                classes: Some(&mixed),
                ..grant
            },
        ] {
            assert_eq!(
                g.admit_as(request(Some(4)), live(), || Some(actor(bad)), None, 1),
                Err(AccessDenied)
            );
        }
        for key in [
            "users.impersonate",
            "users.read.extra",
            "unknown",
            "audit.read",
            "system.config",
        ] {
            let keys = BTreeSet::from(["users.read".into(), key.into()]);
            let bad = Admin {
                permissions: &keys,
                ..grant
            };
            assert_eq!(actor(bad).authorize(7, 3), Err(AccessDenied));
        }
        let missing = BTreeSet::from(["compliance.read".into()]);
        assert_eq!(
            actor(Admin {
                permissions: &missing,
                ..grant
            })
            .authorize(7, 3),
            Err(AccessDenied)
        );
        assert_eq!(
            g.admit_as(request(Some(4)), live(), || Some(actor(grant)), None, 1),
            page(2)
        );
    }

    #[test]
    fn permission_classes_match_the_canonical_catalog() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected = PERM_CLASSES
            .iter()
            .map(|(key, classes)| format!("({key:?}, &{classes:?}),"));
        assert!(entries
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .eq(expected));
    }

    #[test]
    fn only_exact_continuations_spend_their_own_cookie() {
        let mut g = guard();
        assert_eq!(run(&mut g, None, Some(1), 0), page(1));
        assert_eq!(run(&mut g, None, Some(2), 0), page(1));
        for query in [
            Query {
                session_id: 12,
                ..QUERY
            },
            Query {
                base_dn_hash: Pin(8),
                ..QUERY
            },
            Query {
                filter_hash: Pin(8),
                ..QUERY
            },
            Query {
                page_size: 4,
                ..QUERY
            },
        ] {
            let req = Request {
                query,
                ..request(Some(1))
            };
            assert_eq!(
                g.admit_as(req, live(), || Some(USER), None, 1),
                Err(InvalidCookie)
            );
        }
        for duplicate in [0, 1, 2] {
            assert_eq!(run(&mut g, Some(1), Some(duplicate), 1), Err(InvalidCookie));
        }
        assert_eq!(run(&mut g, Some(1), Some(3), 1), page(2));
        assert_eq!(run(&mut g, Some(1), None, 1), Err(Replay));
        assert_eq!(run(&mut g, None, Some(1), 1), Err(InvalidCookie));
        assert_eq!(run(&mut g, Some(2), None, 1), page(2));
        assert_eq!(run(&mut g, Some(3), None, 1), page(3));
        assert_eq!(run(&mut g, Some(3), None, 1), Err(Replay));
    }

    #[test]
    fn zero_size_only_abandons_a_matching_live_cookie() {
        let mut g = guard();
        assert_eq!(run(&mut g, None, Some(1), 0), page(1));
        let mut abandon = |session_id, cookie, next| {
            let query = Query {
                session_id,
                page_size: 0,
                ..QUERY
            };
            g.admit_as(
                Request {
                    query,
                    ..request(cookie)
                },
                live(),
                || Some(USER),
                next,
                1,
            )
        };
        assert_eq!(abandon(11, None, None), Err(InvalidSize));
        assert_eq!(abandon(11, Some(1), Some(Pin(2))), Err(InvalidSize));
        assert_eq!(abandon(12, Some(1), None), Err(InvalidCookie));
        assert_eq!(abandon(11, Some(1), None), Ok(None));
        assert_eq!(run(&mut g, Some(1), None, 1), Err(Replay));
        assert_eq!(run(&mut g, None, Some(2), 1), page(1));
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_clocks_leave_all_state_intact() {
        let mut g = guard();
        let tight = Policy {
            max_page_size: 5,
            ..POLICY
        };
        let snapshot = Live {
            policy: tight,
            ..live()
        };
        assert_eq!(
            g.admit_as(request(None), snapshot, || Some(USER), Some(Pin(1)), 3),
            page(1)
        );
        let disjoint = Policy {
            min_page_size: 6,
            ..POLICY
        };
        assert_eq!(disjoint.validate(POLICY), Ok(()));
        for policy in [
            disjoint,
            Policy {
                min_page_size: 0,
                ..POLICY
            },
            Policy {
                max_page_size: 11,
                ..POLICY
            },
            Policy {
                max_pages: 0,
                ..POLICY
            },
            Policy {
                max_pages: usize::MAX,
                ..POLICY
            },
            Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                ttl_seconds: u64::MAX,
                ..POLICY
            },
            Policy {
                max_cookies: 0,
                ..POLICY
            },
            Policy {
                max_cookies: 7,
                ..POLICY
            },
        ] {
            let snapshot = Live { policy, ..live() };
            assert_eq!(
                g.admit_as(request(Some(1)), snapshot, || Some(USER), None, 99),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 2, i64::MAX - 1, i64::MAX] {
            let snapshot = Live {
                policy: Policy {
                    max_pages: 1,
                    ..POLICY
                },
                ..live()
            };
            assert_eq!(
                g.admit_as(request(Some(1)), snapshot, || Some(USER), None, now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == tight);
        assert_eq!(g.last_now, 3);
        assert_eq!(run(&mut g, Some(1), None, 3), page(2));
    }

    #[test]
    fn valid_tightening_survives_denial_and_page_one_counts() {
        let mut g = guard();
        assert_eq!(run(&mut g, None, Some(1), 0), page(1));
        let policy = Policy {
            max_page_size: 5,
            max_pages: 2,
            ..POLICY
        };
        for page_size in [6, i64::MAX, -1, i64::MIN] {
            let query = Query { page_size, ..QUERY };
            let req = Request {
                query,
                ..request(None)
            };
            assert_eq!(
                g.admit_as(req, Live { policy, ..live() }, || Some(USER), None, 1),
                Err(InvalidSize)
            );
        }
        let query = Query {
            page_size: 6,
            ..QUERY
        };
        let req = Request {
            query,
            ..request(None)
        };
        assert_eq!(
            g.admit_as(req, live(), || Some(USER), None, 1),
            Err(InvalidSize)
        );
        assert_eq!(run(&mut g, Some(1), Some(2), 1), Err(LimitExceeded));
        assert_eq!(run(&mut g, Some(1), None, 1), page(2));
        assert_eq!(run(&mut g, None, Some(3), 1), page(1));
        let snapshot = Live {
            policy: Policy {
                max_pages: 1,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            g.admit_as(request(Some(3)), snapshot, || Some(USER), None, 1),
            Err(LimitExceeded)
        );
        assert_eq!(run(&mut g, None, Some(4), 1), Err(LimitExceeded));
        assert_eq!(run(&mut g, None, None, 1), page(1));
    }

    #[test]
    fn expiry_reclaims_spent_and_live_slots_without_renewing_a_chain() {
        let mut g = Guard::bind(
            BINDING,
            USER,
            Policy {
                max_cookies: 2,
                ..POLICY
            },
        )
        .unwrap();
        let mut step = |prev, next: Option<u8>, now| {
            let snapshot = Live {
                policy: Policy {
                    max_cookies: 2,
                    ..POLICY
                },
                ..live()
            };
            g.admit_as(request(prev), snapshot, || Some(USER), next.map(Pin), now)
        };
        assert_eq!(step(None, Some(1), 0), page(1));
        assert_eq!(step(Some(1), Some(2), 9), page(2));
        assert_eq!(step(Some(1), Some(3), 9), Err(Replay));
        assert_eq!(step(Some(8), Some(3), 9), Err(InvalidCookie));
        assert_eq!(step(Some(2), Some(3), 9), Err(Capacity));
        assert_eq!(step(None, Some(4), 9), Err(Capacity));
        assert_eq!(step(Some(2), None, 10), Err(InvalidCookie));
        assert_eq!(step(None, Some(5), 10), page(1));
        assert_eq!(step(Some(5), Some(6), 10), page(2));
        assert_eq!(step(Some(6), None, 10), page(3));
    }

    #[test]
    fn ttl_tightening_applies_to_existing_cookies_and_cannot_be_reversed() {
        let mut g = guard();
        assert_eq!(run(&mut g, None, Some(1), 0), page(1));
        assert_eq!(run(&mut g, None, Some(2), 1), page(1));
        let snapshot = Live {
            policy: Policy {
                ttl_seconds: 3,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            g.admit_as(request(Some(1)), snapshot, || Some(USER), None, 3),
            Err(InvalidCookie)
        );
        assert_eq!(g.cookies.len(), 1);
        assert_eq!(run(&mut g, Some(2), None, 4), Err(InvalidCookie));
        assert!(g.cookies.is_empty());
    }
}

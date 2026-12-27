//! Immutable SCIM externalId / LDAP sourceAnchor pins under one connector lease.
//! Load the complete trusted inventory (including tombstones) before admitting
//! rows. Only a confirmed empty inventory may start empty. Resolve the target
//! locally, never by matching mutable mail or DN fields. Use the same canonical
//! UTF-8 bytes at preflight and write. Anchor comparisons are case-sensitive.
//!
//! The owner must recheck reach and generation, persist pins atomically with
//! sync effects, and persist terminal evidence even on refusal. After state
//! loss, reconcile all pins under a fresh generation before resuming.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Positive inclusive limits. Live policy can only narrow the owner ceiling.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_pins: usize,
    pub max_anchor_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_pins: crate::ad_diff_planner::MAX_ROWS,
        max_anchor_bytes: crate::scim_group_member_cap_guard::MAX_ID_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_pins).contains(&self.max_pins)
            || !(1..=ceiling.max_anchor_bytes).contains(&self.max_anchor_bytes)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh, independent owner evidence. Several conditions can hold at once.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Policy,
}

/// SHA-256 of the exact anchor bytes, never of the user or attribute name.
#[derive(Clone, Copy)]
pub struct StoredPin {
    pub binding: Binding,
    pub user_id: ActorId,
    pub anchor_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    /// Owner-only snapshot under the lease. Never accept from a sync client.
    Seed(&'a [StoredPin]),
    /// Both protocols share one namespace. Only the same pair may repeat.
    Pin { user_id: ActorId, anchor: &'a str },
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub operation: Operation<'a>,
}

/// In increasing priority. A stronger observation can upgrade a prior fence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Fence {
    Revoked,
    Disabled,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

/// Closed diagnostics with no identity, digest or directory text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidInventory,
    InvalidAnchor,
    Reassignment,
    Capacity,
    AllocationFailed,
}

use Denial::*;

#[derive(Eq, PartialEq)]
struct Anchor(CtOutput<Sha256>);

impl Hash for Anchor {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Index by all 32 bytes. Equality stays with CtOutput.
        self.0.clone().into_bytes().hash(state);
    }
}

impl Anchor {
    fn from_digest(bytes: [u8; 32]) -> Result<Self, Denial> {
        let digest = CtOutput::new(bytes.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(InvalidAnchor);
        }
        Ok(Self(digest))
    }

    fn parse(anchor: &str, limit: usize) -> Result<Self, Denial> {
        if !(1..=limit).contains(&anchor.len()) || anchor.chars().any(forbidden) {
            return Err(InvalidAnchor);
        }
        Self::from_digest(Sha256::digest(anchor.as_bytes()).into())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[derive(Default)]
struct Pins {
    owners: HashMap<Anchor, ActorId>,
    users: HashSet<ActorId>,
}

impl Pins {
    fn reserve(&mut self, count: usize) -> Result<(), Denial> {
        self.owners
            .try_reserve(count)
            .map_err(|_| AllocationFailed)?;
        self.users.try_reserve(count).map_err(|_| AllocationFailed)
    }

    fn load(binding: Binding, rows: &[StoredPin], limit: usize) -> Result<Self, Denial> {
        if rows.len() > limit {
            return Err(Capacity);
        }
        // Build privately. Even an exact duplicate invalidates the snapshot.
        let mut pins = Self::default();
        pins.reserve(rows.len())?;
        for row in rows {
            if row.binding != binding {
                return Err(InvalidBinding);
            }
            let anchor = Anchor::from_digest(row.anchor_sha256)?;
            if !pins.users.insert(row.user_id) || pins.owners.insert(anchor, row.user_id).is_some()
            {
                return Err(InvalidInventory);
            }
        }
        Ok(pins)
    }

    fn pin(&mut self, user_id: ActorId, anchor: Anchor, limit: usize) -> Result<(), Denial> {
        if self.owners.len() > limit {
            return Err(Capacity);
        }
        if let Some(owner) = self.owners.get(&anchor) {
            return if *owner == user_id {
                Ok(())
            } else {
                Err(Reassignment)
            };
        }
        if self.users.contains(&user_id) {
            return Err(Reassignment);
        }
        if self.owners.len() == limit {
            return Err(Capacity);
        }
        self.reserve(1)?;
        self.owners.insert(anchor, user_id);
        self.users.insert(user_id);
        Ok(())
    }
}

/// No reset, expiry or eviction within a connector generation.
pub struct DirSyncAnchorImmutablePinGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Fence>,
    last_now: i64,
    pins: Option<Pins>,
}

impl DirSyncAnchorImmutablePinGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            pins: None,
        })
    }

    /// Clockless observation grants no access. Quarantine is transient and
    /// reported only to an authorized caller of check.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match live.protection {
            Some(Protection::LegalHold) => Some(Fence::LegalHold),
            Some(Protection::Immutable) => Some(Fence::Immutable),
            Some(Protection::Locked) => Some(Fence::Locked),
            None if live.compromised => Some(Fence::Compromised),
            None if live.disabled => Some(Fence::Disabled),
            None if live.revoked => Some(Fence::Revoked),
            None => None,
        };
        self.terminal = self.terminal.max(observed);
        match self.terminal {
            Some(reason) => Err(Fenced(reason)),
            None => Ok(()),
        }
    }

    /// Use a fresh direct session and trusted Unix seconds. Success reserves
    /// a new pair immediately, even if the caller later abandons the write.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        let limit = live.policy.max_pins;
        match request.operation {
            Operation::Seed(rows) if self.pins.is_none() => {
                self.pins = Some(Pins::load(self.binding, rows, limit)?);
            }
            Operation::Seed(_) => return Err(InvalidInventory),
            Operation::Pin { user_id, anchor } => {
                let pins = self.pins.as_mut().ok_or(InvalidInventory)?;
                let anchor = Anchor::parse(anchor, live.policy.max_anchor_bytes)?;
                pins.pin(user_id, anchor, limit)?;
            }
        }
        self.last_now = now;
        Ok(())
    }
}

// Exact security rows (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. Unknown and unclassifiable grants have no entry.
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

// Only sealed principals can supply this private projection.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unrelated unrestricted role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant, |keys| admin.global_any(keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncAnchorImmutablePinGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 9,
        generation: Generation(11),
    };
    const FOREIGN: [Binding; 3] = [
        Binding {
            tenant_id: 8,
            ..BINDING
        },
        Binding {
            connector_id: 8,
            ..BINDING
        },
        Binding {
            generation: Generation(8),
            ..BINDING
        },
    ];
    const POLICY: Policy = Policy {
        max_pins: 2,
        max_anchor_bytes: 16,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        protection: None,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: POLICY,
    };
    const EMPTY: Request<'static> = Request {
        binding: BINDING,
        operation: Operation::Seed(&[]),
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn pin(id: i64, anchor: &str) -> Request<'_> {
        Request {
            binding: BINDING,
            operation: Operation::Pin {
                user_id: actor(id),
                anchor,
            },
        }
    }

    fn stored(id: i64, anchor: &str) -> StoredPin {
        StoredPin {
            binding: BINDING,
            user_id: actor(id),
            anchor_sha256: Sha256::digest(anchor).into(),
        }
    }

    fn seed(guard: &mut Guard, rows: &[StoredPin]) -> Result<(), Denial> {
        let request = Request {
            operation: Operation::Seed(rows),
            ..EMPTY
        };
        guard.check_with(LIVE, request, 0, allow)
    }

    #[test]
    fn cannot_claim_replace_or_swap_even_at_capacity() {
        let mut g = guard();
        let a = pin(1, "one");
        let b = pin(2, "two");
        assert_eq!(g.check_with(LIVE, a, 1, allow), Err(InvalidInventory));
        seed(&mut g, &[stored(1, "one")]).unwrap();
        assert_eq!(
            g.check_with(LIVE, pin(2, "one"), 5, allow),
            Err(Reassignment)
        );
        assert_eq!(g.check_with(LIVE, b, 1, allow), Ok(()));
        for request in [pin(1, "two"), pin(2, "one"), pin(3, "two"), pin(1, "ONE")] {
            assert_eq!(g.check_with(LIVE, request, 2, allow), Err(Reassignment));
        }
        assert_eq!(g.check_with(LIVE, EMPTY, 3, allow), Err(InvalidInventory));
        assert_eq!(g.check_with(LIVE, pin(3, "three"), 3, allow), Err(Capacity));
        for request in [a, b] {
            assert_eq!(g.check_with(LIVE, request, 1, allow), Ok(()));
        }
        let narrowed = Live {
            policy: Policy {
                max_pins: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check_with(narrowed, a, 2, allow), Err(Capacity));
        assert_eq!(g.check_with(LIVE, a, MAX_UNIX_SECONDS, allow), Ok(()));
        assert_eq!(
            g.check_with(LIVE, pin(3, "one"), MAX_UNIX_SECONDS, allow),
            Err(Reassignment)
        );
    }

    #[test]
    fn inventory_is_atomic_unique_and_required_even_for_new_connectors() {
        let mut g = guard();
        let a = stored(1, "one");
        let zero = StoredPin {
            binding: BINDING,
            user_id: actor(2),
            anchor_sha256: [0; 32],
        };
        assert_eq!(seed(&mut g, &[a, zero]), Err(InvalidAnchor));
        for other in [a, stored(1, "two"), stored(2, "one")] {
            assert_eq!(seed(&mut g, &[a, other]), Err(InvalidInventory));
        }
        assert_eq!(seed(&mut g, &[a; 3]), Err(Capacity));
        assert_eq!(
            g.check_with(LIVE, pin(1, "one"), 0, allow),
            Err(InvalidInventory)
        );
        seed(&mut g, &[]).unwrap();
        assert_eq!(g.check_with(LIVE, pin(2, "one"), 0, allow), Ok(()));
        assert_eq!(
            g.check_with(LIVE, pin(2, "two"), 0, allow),
            Err(Reassignment)
        );
        assert_eq!(g.check_with(LIVE, pin(1, "two"), 0, allow), Ok(()));
    }

    #[test]
    fn mixed_inventory_cannot_import_a_pin_from_another_binding() {
        for binding in FOREIGN {
            let mut g = guard();
            let foreign = StoredPin {
                binding,
                ..stored(2, "two")
            };
            assert_eq!(
                seed(&mut g, &[stored(1, "one"), foreign]),
                Err(InvalidBinding)
            );
            seed(&mut g, &[stored(2, "one")]).unwrap();
            assert_eq!(g.check_with(LIVE, pin(1, "two"), 0, allow), Ok(()));
        }
    }

    #[test]
    fn foreign_evidence_or_request_cannot_inspect_or_modify_a_fence() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(InvalidBinding)));
        }
        let revoked = Live {
            revoked: true,
            ..LIVE
        };
        let stronger = Live {
            disabled: true,
            quarantined: true,
            ..LIVE
        };
        for binding in FOREIGN {
            let mut g = guard();
            let foreign = Request {
                binding,
                ..pin(1, "one")
            };
            let wrong_live = Live {
                binding,
                ..stronger
            };
            for expected in [Ok(()), Err(Fenced(Fence::Revoked))] {
                for (live, request) in [
                    (stronger, foreign),
                    (wrong_live, EMPTY),
                    (wrong_live, foreign),
                ] {
                    assert_eq!(
                        g.check_with(live, request, -1, |_| unreachable!()),
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.observe(wrong_live), Err(InvalidBinding));
                assert_eq!(g.observe(LIVE), expected);
                assert_eq!(g.observe(revoked), Err(Fenced(Fence::Revoked)));
            }
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_access_clock_and_inventory() {
        let revoked = Live {
            revoked: true,
            quarantined: true,
            policy: Policy {
                max_pins: 0,
                ..POLICY
            },
            ..LIVE
        };
        let disabled = Live {
            disabled: true,
            ..revoked
        };
        let compromised = Live {
            compromised: true,
            ..disabled
        };
        let protected = |protection| Live {
            protection: Some(protection),
            ..compromised
        };
        let mut g = guard();
        for (live, fence) in [
            (revoked, Fence::Revoked),
            (disabled, Fence::Disabled),
            (compromised, Fence::Compromised),
            (protected(Protection::Locked), Fence::Locked),
            (protected(Protection::Immutable), Fence::Immutable),
            (protected(Protection::LegalHold), Fence::LegalHold),
        ] {
            let expected = Err(Fenced(fence));
            assert_eq!(guard().observe(live), expected);
            assert_eq!(
                g.check_with(live, EMPTY, i64::MAX, |_| unreachable!()),
                expected
            );
            assert_eq!(g.observe(LIVE), expected);
            assert_eq!(g.observe(revoked), expected);
        }
    }

    #[test]
    fn authorization_masks_transient_state_and_all_validation() {
        let mut g = guard();
        let quarantine = Live {
            quarantined: true,
            ..LIVE
        };
        let invalid = Live {
            policy: Policy {
                max_anchor_bytes: 0,
                ..POLICY
            },
            ..LIVE
        };
        let rows = [stored(1, "one"); 3];
        let too_many = Request {
            operation: Operation::Seed(&rows),
            ..EMPTY
        };
        for (live, request, now) in [
            (quarantine, EMPTY, 0),
            (invalid, EMPTY, 0),
            (LIVE, EMPTY, i64::MAX),
            (LIVE, too_many, 0),
            (LIVE, pin(1, ""), 0),
            (LIVE, EMPTY, 20),
        ] {
            assert_eq!(
                g.check_with(live, request, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(g.check_with(quarantine, EMPTY, 10, allow), Err(Quarantined));
        seed(&mut g, &[]).unwrap();
        assert_eq!(g.check_with(LIVE, pin(1, "x"), 0, allow), Ok(()));
        assert_eq!(
            g.check_with(LIVE, pin(2, "x"), 0, |_| Err(Forbidden)),
            Err(Forbidden)
        );
    }

    #[test]
    fn invalid_limits_and_time_never_advance_or_install_pins() {
        let mut g = guard();
        seed(&mut g, &[]).unwrap();
        let request = pin(1, "x");
        for policy in [
            Policy {
                max_pins: 0,
                ..POLICY
            },
            Policy {
                max_pins: usize::MAX,
                ..POLICY
            },
            Policy {
                max_anchor_bytes: 0,
                ..POLICY
            },
            Policy {
                max_anchor_bytes: usize::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, request, 99, allow),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.check_with(
                Live {
                    policy: Policy::MAX,
                    ..LIVE
                },
                request,
                99,
                allow
            ),
            Err(InvalidPolicy)
        );
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check_with(LIVE, request, now, allow), Err(InvalidClock));
        }
        assert_eq!(g.check_with(LIVE, pin(2, "x"), 1, allow), Ok(()));
        assert_eq!(g.check_with(LIVE, pin(3, "y"), 0, allow), Err(InvalidClock));
        assert_eq!(g.check_with(LIVE, pin(1, "y"), 1, allow), Ok(()));
    }

    #[test]
    fn reject_invisible_anchors_before_hashing_and_bound_utf8_bytes() {
        let mut g = guard();
        seed(&mut g, &[]).unwrap();
        let mut invalid = |anchor: &str| {
            assert_eq!(
                g.check_with(LIVE, pin(1, anchor), 99, allow),
                Err(InvalidAnchor)
            );
        };
        invalid("");
        invalid(" ");
        invalid("123456789012345é");
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{c}', '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}',
                '\u{2007}', '\u{200d}', '\u{2028}', '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}',
                '\u{feff}', '\u{ffa0}',
            ])
        {
            invalid(&format!("a{c}b"));
        }
        let exact = pin(1, "12345678901234é");
        let live = Live {
            policy: Policy {
                max_anchor_bytes: 15,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check_with(live, exact, 99, allow), Err(InvalidAnchor));
        assert_eq!(g.check_with(LIVE, exact, 0, allow), Ok(()));
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(security, set(SECURITY_PERMISSIONS));
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert!(!security.contains("users.impersonate"));
    }

    #[test]
    fn require_direct_user_and_exact_security_permissions() {
        let session = (actor(5), Generation(4));
        let tenant = BINDING.tenant_id;
        let security = set(&["security"]);
        let permissions = set(&["identity.write"]);
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(writer.require_direct_user(tenant, |_| false), Ok(()));
        let zero = (actor(5), Generation(0));
        for invalid in [
            Writer {
                user: zero,
                admin: zero,
                ..writer
            },
            Writer {
                user: (actor(6), session.1),
                ..writer
            },
            Writer {
                admin: (session.0, Generation(5)),
                ..writer
            },
            Writer {
                guest: true,
                ..writer
            },
            Writer {
                impersonated: true,
                ..writer
            },
            Writer {
                agent: true,
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&set(&[])),
                ..writer
            },
            Writer {
                classes: Some(&set(&["audit"])),
                ..writer
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(tenant, |_| true),
                Err(Forbidden)
            );
        }
        for grants in [
            set(&["users.read"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "users.create"]),
            set(&["identity.write", "identity.write.extra"]),
        ] {
            let invalid = Writer {
                permissions: &grants,
                ..writer
            };
            assert_eq!(
                invalid.require_direct_user(tenant, |_| true),
                Err(Forbidden)
            );
        }
        let full = Writer {
            permissions: &set(SECURITY_PERMISSIONS),
            ..writer
        };
        assert_eq!(full.require_direct_user(tenant, |_| false), Ok(()));
        for mixed in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(mixed.require_direct_user(tenant, |_| false), Err(Forbidden));
            assert_eq!(
                mixed.require_direct_user(tenant, |p| p == ["identity.write"]),
                Ok(())
            );
        }
    }
}

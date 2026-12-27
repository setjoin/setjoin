//! SCIM/LDAP preflight for one complete post-merge group under the source lease.
//! Resolve members and immutable anchors locally. Load privilege (including
//! inherited grants), owner status and pre-existing pins independently of the
//! proposal. Never derive identity from a display name, email address or DN.
//!
//! Keep one guard per connector generation. Persist floors and fences even on
//! refusal. Success spends the group revision immediately. Recheck reach,
//! revision and generation at atomic apply. Reconcile under a fresh generation
//! after state loss. No directory text or transferable grant in the result.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::MAX_ROWS;
pub use crate::dirsync_anchor_immutable_pin_guard::{Binding, Fence, Protection};
pub use crate::dirsync_delta_cursor_guard::MAX_TTL_SECONDS;
pub use crate::group_writeback_cap_guard::{GroupKind, Member};
pub use crate::scim_group_member_cap_guard::MAX_GROUP_MEMBERS;
pub use crate::upn_suffix_allow_guard::MAX_DOMAINS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

pub const MAX_OWNERS: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub min_owners: usize,
    pub max_members: usize,
    pub allow_external_owners: bool,
    pub allow_guest_owners: bool,
    /// Verified DNS names. No wildcards or implicit subdomains.
    pub allowed_owner_domains: &'a [&'a str],
    /// Maximum lifetime of a source revision, exclusive at expiry.
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Policy<'a>,
}

/// Authoritative local account and its independent, group-specific pin.
/// A guest can never contribute to the privileged owner minimum.
#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub binding: Binding,
    pub group_id: i64,
    pub user_id: ActorId,
    pub domain: &'a str,
    pub external: bool,
    pub guest: bool,
    pub pinned_anchor_sha256: Option<[u8; 32]>,
}

/// Load under the lease for this group only. Revisions increase strictly
/// per group. Their Unix issue times are immutable and nondecreasing.
#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub binding: Binding,
    pub group_id: i64,
    pub kind: GroupKind,
    pub revision: u64,
    pub issued_at: i64,
    pub owners: &'a [Owner<'a>],
}

#[derive(Clone, Copy)]
pub struct OwnerRef {
    pub user_id: ActorId,
    /// Computed from the authenticated immutable source anchor by the adapter.
    pub anchor_sha256: [u8; 32],
}

/// Complete replacement. Owner and member links are independent relations.
/// Every privileged owner needs a pre-existing pin, even above the minimum.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub group_id: i64,
    pub revision: u64,
    pub owners: &'a [OwnerRef],
    pub members: &'a [Member],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidInventory,
    OwnerLimit,
    MemberLimit,
    DuplicateMember,
    InvalidOwner,
    OwnerDomain,
    ExternalOwner,
    GuestOwner,
    PinMismatch,
    Orphan,
    Replay,
    Expired,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

struct Floor {
    min_owners: usize,
    max_members: usize,
    allow_external_owners: bool,
    allow_guest_owners: bool,
    allowed_owner_domains: HashSet<String>,
    ttl_seconds: i64,
}

fn canonical_domain(raw: &str) -> Result<String, Denial> {
    // Bound and reject non-LDH input before any folding or URL parsing.
    setjoin_http_wire::input::domain(raw).map_err(|_| InvalidPolicy)?;
    let mut name = String::new();
    name.try_reserve(raw.len()).map_err(|_| AllocationFailed)?;
    name.push_str(raw);
    name.make_ascii_lowercase();
    let (_, last) = name.rsplit_once('.').ok_or(InvalidPolicy)?;
    // Reject every WHATWG numeric ending, including abbreviated, octal
    // and hexadecimal addresses. IDNA aliases are outside this contract.
    if name.split('.').any(|label| label.starts_with("xn--"))
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidPolicy);
    }
    // As in the UPN guard, use authz's WHATWG special-host parser locally.
    let prefix = "https://";
    let mut url = String::new();
    url.try_reserve(prefix.len().checked_add(name.len()).ok_or(InvalidPolicy)?)
        .map_err(|_| AllocationFailed)?;
    url.push_str(prefix);
    url.push_str(&name);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(InvalidPolicy);
    }
    Ok(name)
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_OWNERS).contains(&policy.min_owners)
            || !(1..=MAX_GROUP_MEMBERS).contains(&policy.max_members)
            || !(1..=MAX_DOMAINS).contains(&policy.allowed_owner_domains.len())
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        let mut domains = HashSet::new();
        domains
            .try_reserve(policy.allowed_owner_domains.len())
            .map_err(|_| AllocationFailed)?;
        for domain in policy.allowed_owner_domains {
            if !domains.insert(canonical_domain(domain)?) {
                return Err(InvalidPolicy);
            }
        }
        Ok(Self {
            min_owners: policy.min_owners,
            max_members: policy.max_members,
            allow_external_owners: policy.allow_external_owners,
            allow_guest_owners: policy.allow_guest_owners,
            allowed_owner_domains: domains,
            ttl_seconds: policy.ttl_seconds,
        })
    }

    fn tighten(&self, live: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(live)?;
        next.allowed_owner_domains
            .retain(|name| self.allowed_owner_domains.contains(name));
        if next.allowed_owner_domains.is_empty() {
            return Err(InvalidPolicy);
        }
        next.min_owners = next.min_owners.max(self.min_owners);
        next.max_members = next.max_members.min(self.max_members);
        next.allow_external_owners &= self.allow_external_owners;
        next.allow_guest_owners &= self.allow_guest_owners;
        next.ttl_seconds = next.ttl_seconds.min(self.ttl_seconds);
        Ok(next)
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared reads. A parity test guards against catalog drift.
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

// Private projection of the fresh sealed principals.
struct Approver<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Approver<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::IDENTITY_WRITE;
        // Reach and identity.write must come from one tenant assignment.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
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
            return Err(Forbidden);
        }
        Ok(())
    }
}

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
            return Err(PinMismatch);
        }
        Ok(Self(digest))
    }
}

struct Spent {
    revision: u64,
    issued_at: i64,
}

pub struct DirSyncGroupOwnerPinGuard {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Floor,
    last_now: i64,
    spent: HashMap<i64, Spent>,
}

impl DirSyncGroupOwnerPinGuard {
    pub fn new(binding: Binding, floor: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(floor)?,
            last_now: 0,
            spent: HashMap::new(),
        })
    }

    /// Clockless observation grants no access. Quarantine is transient and
    /// reported only to an authorized caller of check.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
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

    /// Use fresh sealed principals and trusted Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        inventory: Inventory<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, inventory, now, |tenant| {
            Approver {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                global_write: admin.global_any(&crate::IDENTITY_WRITE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(tenant)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        inventory: Inventory<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || inventory.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        let expired_through = now.checked_sub(floor.ttl_seconds).ok_or(InvalidClock)?;

        // A valid tightening survives a refused replacement. A stale policy
        // cannot revive a revision after its replay entry has been reclaimed.
        if now != self.last_now || floor.ttl_seconds != self.held_floor.ttl_seconds {
            self.spent
                .retain(|_, entry| entry.issued_at > expired_through);
        }
        self.held_floor = floor;
        self.last_now = now;

        if inventory.group_id <= 0
            || inventory.group_id != request.group_id
            || inventory.kind == GroupKind::Unknown
            || inventory.revision == 0
            || inventory.revision != request.revision
            || !(0..=now).contains(&inventory.issued_at)
        {
            return Err(InvalidInventory);
        }
        if inventory.issued_at <= expired_through {
            return Err(Expired);
        }
        let previous = self.spent.get(&inventory.group_id);
        if previous.is_some_and(|old| {
            inventory.revision <= old.revision || inventory.issued_at < old.issued_at
        }) {
            return Err(Replay);
        }
        self.held_floor.validate(request, inventory)?;
        if previous.is_none() {
            if self.spent.len() >= MAX_ROWS {
                return Err(HistoryFull);
            }
            self.spent.try_reserve(1).map_err(|_| AllocationFailed)?;
        }
        self.spent.insert(
            inventory.group_id,
            Spent {
                revision: inventory.revision,
                issued_at: inventory.issued_at,
            },
        );
        Ok(())
    }
}

impl Floor {
    fn validate(&self, request: Request<'_>, inventory: Inventory<'_>) -> Result<(), Denial> {
        if request.owners.len() > MAX_OWNERS || inventory.owners.len() > MAX_OWNERS {
            return Err(OwnerLimit);
        }
        if request.members.len() > self.max_members {
            return Err(MemberLimit);
        }
        let mut members = HashSet::new();
        members
            .try_reserve(request.members.len())
            .map_err(|_| AllocationFailed)?;
        for member in request.members {
            if member.tenant_id != request.binding.tenant_id {
                return Err(InvalidInventory);
            }
            if !members.insert(member.user_id) {
                return Err(DuplicateMember);
            }
        }

        let mut candidates = HashMap::new();
        candidates
            .try_reserve(inventory.owners.len())
            .map_err(|_| AllocationFailed)?;
        for owner in inventory.owners {
            if owner.binding != inventory.binding
                || owner.group_id != inventory.group_id
                || candidates.insert(owner.user_id, owner).is_some()
            {
                return Err(InvalidInventory);
            }
        }

        let privileged = inventory.kind != GroupKind::Ordinary;
        let mut anchors = HashSet::new();
        anchors
            .try_reserve(request.owners.len())
            .map_err(|_| AllocationFailed)?;
        let mut retained = 0usize;
        for proposed in request.owners {
            // Removal also rejects a second reference to the same account.
            let owner = candidates.remove(&proposed.user_id).ok_or(InvalidOwner)?;
            if owner.external && !self.allow_external_owners {
                return Err(ExternalOwner);
            }
            if owner.guest && !self.allow_guest_owners {
                return Err(GuestOwner);
            }
            if owner.domain.len() > 253
                || !self
                    .allowed_owner_domains
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(owner.domain))
            {
                return Err(OwnerDomain);
            }
            let anchor = Anchor::from_digest(proposed.anchor_sha256)?;
            if let Some(pin) = owner.pinned_anchor_sha256 {
                if Anchor::from_digest(pin)? != anchor {
                    return Err(PinMismatch);
                }
                if !owner.guest {
                    retained = retained.checked_add(1).ok_or(OwnerLimit)?;
                }
            } else if privileged {
                // Directory sync cannot grant a new privileged owner a pin.
                return Err(PinMismatch);
            }
            if !anchors.insert(anchor) {
                return Err(InvalidOwner);
            }
        }
        if privileged && retained < self.min_owners {
            return Err(Orphan);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncGroupOwnerPinGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 22,
        generation: Generation(5),
    };
    const POLICY: Policy<'static> = Policy {
        min_owners: 1,
        max_members: 4,
        allow_external_owners: true,
        allow_guest_owners: true,
        allowed_owner_domains: &["example.test", "partner.test"],
        ttl_seconds: 60,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        protection: None,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: POLICY,
    };
    const STRICT: Policy<'static> = Policy {
        min_owners: 2,
        max_members: 2,
        allow_external_owners: false,
        allow_guest_owners: false,
        allowed_owner_domains: &["EXAMPLE.test"],
        ttl_seconds: 10,
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn account(id: u8) -> ActorId {
        ActorId::new(i64::from(id)).unwrap()
    }

    fn owner(id: u8) -> Owner<'static> {
        Owner {
            binding: BINDING,
            group_id: 1,
            user_id: account(id),
            domain: "example.TEST",
            external: false,
            guest: false,
            pinned_anchor_sha256: Some([id; 32]),
        }
    }

    fn reference(id: u8) -> OwnerRef {
        OwnerRef {
            user_id: account(id),
            anchor_sha256: [id; 32],
        }
    }

    fn member(id: u8) -> Member {
        Member {
            tenant_id: BINDING.tenant_id,
            user_id: account(id),
        }
    }

    fn inventory<'a>(owners: &'a [Owner<'a>]) -> Inventory<'a> {
        Inventory {
            binding: BINDING,
            group_id: 1,
            kind: GroupKind::Privileged,
            revision: 1,
            issued_at: 0,
            owners,
        }
    }

    fn request(owners: &[OwnerRef]) -> Request<'_> {
        Request {
            binding: BINDING,
            group_id: 1,
            revision: 1,
            owners,
            members: &[],
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn all_bindings_precede_observation_and_terminal_disclosure() {
        for bad in [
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
            assert!(matches!(Guard::new(bad, POLICY), Err(InvalidBinding)));
        }
        let disabled = Live {
            disabled: true,
            ..LIVE
        };
        for binding in [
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
        ] {
            let mut g = guard();
            let foreign_request = Request {
                binding,
                ..request(&[])
            };
            let foreign_inventory = Inventory {
                binding,
                ..inventory(&[])
            };
            let foreign_live = Live {
                binding,
                ..disabled
            };
            for live in [
                disabled,
                Live {
                    quarantined: true,
                    ..LIVE
                },
                LIVE,
            ] {
                for (signal, req, inv) in [
                    (live, foreign_request, inventory(&[])),
                    (live, request(&[]), foreign_inventory),
                    (foreign_live, request(&[]), inventory(&[])),
                ] {
                    assert_eq!(
                        g.check_with(signal, req, inv, -1, |_| unreachable!()),
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.observe(foreign_live), Err(InvalidBinding));
                if live.disabled {
                    assert_eq!(g.observe(LIVE), Ok(()));
                    assert_eq!(g.observe(disabled), Err(Fenced(Fence::Disabled)));
                }
            }
        }
    }

    #[test]
    fn clockless_fences_upgrade_and_quarantine_never_latches() {
        let mut g = guard();
        let quarantine = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(
            g.check_with(quarantine, request(&[]), inventory(&[]), -1, allow),
            Err(Quarantined)
        );
        assert_eq!(
            g.check_with(
                LIVE,
                request(&[reference(1)]),
                inventory(&[owner(1)]),
                0,
                allow
            ),
            Ok(())
        );
        let mut live = Live {
            revoked: true,
            ..quarantine
        };
        let denied = g.check_with(
            live,
            request(&[]),
            inventory(&[]),
            i64::MAX,
            |_| unreachable!(),
        );
        assert_eq!(denied, Err(Fenced(Fence::Revoked)));
        live.disabled = true;
        assert_eq!(g.observe(live), Err(Fenced(Fence::Disabled)));
        live.compromised = true;
        assert_eq!(g.observe(live), Err(Fenced(Fence::Compromised)));
        for (protection, reason) in [
            (Protection::Locked, Fence::Locked),
            (Protection::Immutable, Fence::Immutable),
            (Protection::LegalHold, Fence::LegalHold),
        ] {
            live.protection = Some(protection);
            assert_eq!(g.observe(live), Err(Fenced(reason)));
            assert_eq!(g.observe(LIVE), Err(Fenced(reason)));
        }
    }

    #[test]
    fn authorization_masks_quarantine_limits_clock_and_inventory() {
        let mut g = guard();
        let many = [member(1); 5];
        let req = Request {
            members: &many,
            ..request(&[])
        };
        for live in [
            LIVE,
            Live {
                quarantined: true,
                ..LIVE
            },
            Live {
                policy: Policy {
                    max_members: 0,
                    ..POLICY
                },
                ..LIVE
            },
            Live {
                policy: STRICT,
                ..LIVE
            },
        ] {
            for now in [50, -1, i64::MAX] {
                assert_eq!(
                    g.check_with(live, req, inventory(&[]), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor.min_owners, 1);
        assert!(g.spent.is_empty());
    }

    #[test]
    fn only_distinct_retained_non_guest_pins_count() {
        let mut g = guard();
        let rows = [
            owner(1),
            Owner {
                guest: true,
                ..owner(2)
            },
        ];
        let inv = inventory(&rows);
        let refs = [reference(1), reference(2)];
        for kind in [GroupKind::Privileged, GroupKind::AdminRole] {
            let current = Inventory { kind, ..inv };
            for req in [request(&[]), request(&refs[1..])] {
                assert_eq!(g.check_with(LIVE, req, current, 0, allow), Err(Orphan));
            }
        }
        let both = request(&refs);
        let strict = Live {
            policy: Policy {
                min_owners: 2,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check_with(strict, both, inv, 0, allow), Err(Orphan));
        assert_eq!(
            g.check_with(LIVE, request(&[reference(1); 2]), inv, 0, allow),
            Err(InvalidOwner)
        );
        assert_eq!(
            g.check_with(LIVE, request(&[reference(3)]), inv, 0, allow),
            Err(InvalidOwner)
        );
        assert_eq!(
            g.check_with(LIVE, both, inventory(&[owner(1); 2]), 0, allow),
            Err(InvalidInventory)
        );
        assert_eq!(
            g.check_with(LIVE, both, inventory(&[owner(1), owner(2)]), 0, allow),
            Ok(())
        );
        assert_eq!(guard().check_with(LIVE, both, inv, 0, allow), Ok(()));
        assert_eq!(
            guard().check_with(
                LIVE,
                request(&[]),
                Inventory {
                    kind: GroupKind::Ordinary,
                    ..inv
                },
                0,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn pins_cannot_be_swapped_zeroed_or_reused_across_accounts() {
        let mut g = guard();
        let refs = [reference(1)];
        for pin in [None, Some([0; 32]), Some([2; 32])] {
            let row = Owner {
                pinned_anchor_sha256: pin,
                ..owner(1)
            };
            assert_eq!(
                g.check_with(LIVE, request(&refs), inventory(&[row]), 0, allow),
                Err(PinMismatch)
            );
        }
        for digest in [[0; 32], [2; 32]] {
            let proposed = OwnerRef {
                anchor_sha256: digest,
                ..reference(1)
            };
            assert_eq!(
                g.check_with(LIVE, request(&[proposed]), inventory(&[owner(1)]), 0, allow),
                Err(PinMismatch)
            );
        }
        let duplicate = Owner {
            user_id: account(2),
            ..owner(1)
        };
        let alias = OwnerRef {
            user_id: account(2),
            ..reference(1)
        };
        assert_eq!(
            g.check_with(
                LIVE,
                request(&[reference(1), alias]),
                inventory(&[owner(1), duplicate]),
                0,
                allow
            ),
            Err(InvalidOwner)
        );
        assert!(g.spent.is_empty());
    }

    #[test]
    fn tighter_floor_survives_refusal_and_stale_looser_evidence() {
        let mut g = guard();
        let rows = [owner(1), owner(2)];
        let inv = inventory(&rows);
        let refs = [reference(1), reference(2)];
        let members = [member(1), member(2)];
        let req = Request {
            members: &members,
            ..request(&refs)
        };
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(
            g.check_with(strict, request(&refs[..1]), inv, 1, allow),
            Err(Orphan)
        );
        assert_eq!(
            g.check_with(LIVE, request(&refs[..1]), inv, 2, allow),
            Err(Orphan)
        );
        let over = Request {
            members: &[member(1), member(2), member(3)],
            ..req
        };
        assert_eq!(g.check_with(LIVE, over, inv, 2, allow), Err(MemberLimit));
        for (row, reason) in [
            (
                Owner {
                    guest: true,
                    ..owner(2)
                },
                GuestOwner,
            ),
            (
                Owner {
                    external: true,
                    ..owner(2)
                },
                ExternalOwner,
            ),
            (
                Owner {
                    domain: "partner.test",
                    ..owner(2)
                },
                OwnerDomain,
            ),
            (
                Owner {
                    domain: "sub.example.test",
                    ..owner(2)
                },
                OwnerDomain,
            ),
        ] {
            assert_eq!(
                g.check_with(LIVE, req, inventory(&[owner(1), row]), 2, allow),
                Err(reason)
            );
        }
        assert_eq!(g.check_with(LIVE, req, inv, 9, allow), Ok(()));
        assert_eq!(g.check_with(LIVE, req, inv, 10, allow), Err(Expired));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn disjoint_intersection_cannot_change_floor_clock_or_replay_cache() {
        let mut g = guard();
        let owners = [owner(1)];
        let refs = [reference(1)];
        let req = request(&refs);
        let inv = inventory(&owners);
        let narrowed = Policy {
            allowed_owner_domains: &["example.test"],
            ..POLICY
        };
        assert_eq!(
            g.check_with(
                Live {
                    policy: narrowed,
                    ..LIVE
                },
                req,
                inv,
                1,
                allow
            ),
            Ok(())
        );
        // Valid against the initial set but disjoint from the held set.
        let disjoint = Policy {
            allowed_owner_domains: &["partner.test"],
            ..STRICT
        };
        assert!(Floor::new(disjoint).is_ok());
        for policy in [
            disjoint,
            Policy {
                ttl_seconds: 0,
                ..STRICT
            },
            Policy {
                min_owners: 0,
                ..STRICT
            },
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, req, inv, 100, allow),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                g.check_with(
                    Live {
                        policy: STRICT,
                        ..LIVE
                    },
                    req,
                    inv,
                    now,
                    allow
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(
            g.held_floor.allowed_owner_domains,
            HashSet::from(["example.test".to_owned()])
        );
        assert_eq!(g.held_floor.min_owners, POLICY.min_owners);
        assert_eq!(g.held_floor.max_members, POLICY.max_members);
        assert_eq!(g.held_floor.ttl_seconds, POLICY.ttl_seconds);
        assert!(g.held_floor.allow_external_owners && g.held_floor.allow_guest_owners);
        assert_eq!(g.check_with(LIVE, req, inv, 2, allow), Err(Replay));
    }

    #[test]
    fn a_valid_anchor_cannot_borrow_another_groups_or_connectors_pin() {
        let mut g = guard();
        let refs = [reference(1)];
        let req = request(&refs);
        for row in [
            Owner {
                group_id: 2,
                ..owner(1)
            },
            Owner {
                binding: Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                ..owner(1)
            },
            Owner {
                binding: Binding {
                    connector_id: 23,
                    ..BINDING
                },
                ..owner(1)
            },
            Owner {
                binding: Binding {
                    generation: Generation(4),
                    ..BINDING
                },
                ..owner(1)
            },
        ] {
            assert_eq!(
                g.check_with(LIVE, req, inventory(&[row]), 0, allow),
                Err(InvalidInventory)
            );
        }
        assert_eq!(
            g.check_with(LIVE, req, inventory(&[owner(1)]), 0, allow),
            Ok(())
        );
    }

    #[test]
    fn replay_is_per_group_and_reclaimed_only_after_expiry() {
        let mut g = guard();
        let owners = [owner(1)];
        let refs = [reference(1)];
        let req = request(&refs);
        let inv = inventory(&owners);
        assert_eq!(g.check_with(LIVE, req, inv, 0, allow), Ok(()));
        assert_eq!(g.check_with(LIVE, req, inv, 1, allow), Err(Replay));
        let other = Request { group_id: 2, ..req };
        let other_owners = [Owner {
            group_id: 2,
            ..owner(1)
        }];
        let second = Inventory {
            group_id: 2,
            owners: &other_owners,
            issued_at: 1,
            ..inv
        };
        assert_eq!(g.check_with(LIVE, other, second, 1, allow), Ok(()));
        assert_eq!(g.spent.len(), 2);
        assert_eq!(g.check_with(LIVE, req, inv, 60, allow), Err(Expired));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.check_with(LIVE, other, second, 60, allow), Err(Replay));
        let newer = Request {
            revision: 2,
            ..other
        };
        let current = Inventory {
            revision: 2,
            issued_at: 60,
            ..second
        };
        assert_eq!(g.check_with(LIVE, newer, current, 60, allow), Ok(()));
        assert_eq!(g.check_with(LIVE, other, second, 60, allow), Err(Replay));
        assert_eq!(g.check_with(LIVE, newer, current, 120, allow), Err(Expired));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn reject_incomplete_inventory_and_bound_both_tables_before_allocation() {
        let mut g = guard();
        let owners = [owner(1)];
        let refs = [reference(1)];
        let req = request(&refs);
        let inv = inventory(&owners);
        for bad in [
            Inventory { group_id: 2, ..inv },
            Inventory {
                kind: GroupKind::Unknown,
                ..inv
            },
            Inventory {
                issued_at: -1,
                ..inv
            },
            Inventory {
                issued_at: 1,
                ..inv
            },
            Inventory { revision: 2, ..inv },
        ] {
            assert_eq!(
                g.check_with(LIVE, req, bad, 0, allow),
                Err(InvalidInventory)
            );
        }
        let too_many = vec![owner(1); MAX_OWNERS + 1];
        assert_eq!(
            g.check_with(LIVE, req, inventory(&too_many), 0, allow),
            Err(OwnerLimit)
        );
        let too_many = vec![reference(1); MAX_OWNERS + 1];
        assert_eq!(
            g.check_with(LIVE, request(&too_many), inv, 0, allow),
            Err(OwnerLimit)
        );
        let duplicate = Request {
            members: &[member(1); 2],
            ..req
        };
        assert_eq!(
            g.check_with(LIVE, duplicate, inv, 0, allow),
            Err(DuplicateMember)
        );
        let foreign = Member {
            tenant_id: 8,
            ..member(1)
        };
        assert_eq!(
            g.check_with(
                LIVE,
                Request {
                    members: &[foreign],
                    ..req
                },
                inv,
                0,
                allow
            ),
            Err(InvalidInventory)
        );
        assert_eq!(g.check_with(LIVE, req, inv, 0, allow), Ok(()));
    }

    #[test]
    fn policy_rejects_unbounded_invalid_and_aliased_inputs() {
        let many = vec!["example.test"; MAX_DOMAINS + 1];
        for policy in [
            Policy {
                allowed_owner_domains: &[],
                ..POLICY
            },
            Policy {
                allowed_owner_domains: &many,
                ..POLICY
            },
            Policy {
                allowed_owner_domains: &["EXAMPLE.test", "example.test"],
                ..POLICY
            },
            Policy {
                max_members: 0,
                ..POLICY
            },
            Policy {
                max_members: MAX_GROUP_MEMBERS + 1,
                ..POLICY
            },
            Policy {
                min_owners: MAX_OWNERS + 1,
                ..POLICY
            },
            Policy {
                ttl_seconds: i64::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
        }
        for bad in [
            "",
            "localhost",
            ".local",
            "*.example.test",
            "example.test.",
            "example.test:1",
            "a..test",
            "xn--a.test",
            "127.1",
            "example.0x7f",
            "1.2.3.4",
            "[::1]",
            "a%2etest",
            "a@b.test",
        ] {
            assert_eq!(canonical_domain(bad), Err(InvalidPolicy));
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2007}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                canonical_domain(&format!("exa{c}mple.test")),
                Err(InvalidPolicy)
            );
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    fn approver<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Approver<'a> {
        let session = (ActorId::new(8).unwrap(), Generation(2));
        Approver {
            user: session,
            admin: session,
            domain: Some(BINDING.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(BINDING.tenant_id),
            unconfined: true,
            roles: 1,
            global_write: false,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn requires_direct_session_and_one_tenant_role_without_splicing() {
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "identity.write"]);
        let valid = approver(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        assert_eq!(valid.authorize(tenant), Ok(()));
        let stale = (valid.user.0, Generation(0));
        for bad in [
            Approver {
                user: stale,
                admin: stale,
                ..valid
            },
            Approver {
                admin: (valid.user.0, Generation(1)),
                ..valid
            },
            Approver {
                admin: (ActorId::new(9).unwrap(), valid.user.1),
                ..valid
            },
            Approver {
                domain: None,
                ..valid
            },
            Approver {
                domain: Some(3),
                ..valid
            },
            Approver {
                guest: true,
                ..valid
            },
            Approver {
                impersonated: true,
                ..valid
            },
            Approver {
                agent: true,
                ..valid
            },
            Approver {
                admin_scope: Some(8),
                ..valid
            },
            Approver {
                admin_scope: None,
                ..valid
            },
            Approver { roles: 0, ..valid },
            Approver { roles: 2, ..valid },
            Approver {
                global_write: true,
                ..valid
            },
            Approver {
                unconfined: false,
                ..valid
            },
            Approver {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_class_and_permission_subset_are_exact() {
        let security = set(&["security"]);
        let all = set(SECURITY_PERMISSIONS);
        let tenant = BINDING.tenant_id;
        assert_eq!(approver(&security, &all).authorize(tenant), Ok(()));
        assert_eq!(
            approver(&security, &set(&crate::IDENTITY_WRITE)).authorize(tenant),
            Ok(())
        );
        for classes in [set(&[]), set(&["system"]), set(&["security", "audit"])] {
            assert_eq!(approver(&classes, &all).authorize(tenant), Err(Forbidden));
        }
        for grants in [
            set(&["users.read"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "audit.read"]),
            set(&["identity.write", "users.delete"]),
            set(&["identity.write", "identity.write.extra"]),
        ] {
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
        for invalid in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let grants = set(&["identity.write", &format!("users.read{invalid}")]);
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn permissions_match_the_security_column_of_perm_classes() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}

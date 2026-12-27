//! Preflight the complete SCIM/LDAP identity patch under one connector lease.
//! Map to final scalar names before admission, preserving duplicates and
//! explicit removals. Use the same UTF-8 bytes for hashing and atomic apply.
//! Resolve the target by immutable anchor, never by address or DN.
//!
//! Only the owner supplies current pins and verified single-use approvals.
//! Recheck reach, generation and current values at commit. Persist fences,
//! floors, clock and spent approvals even on abandoned writes. Reconcile
//! under a fresh generation after state loss.
#![forbid(unsafe_code)]

use crate::delta_token_replay_guard::MAX_HISTORY;
pub use crate::dirsync_anchor_immutable_pin_guard::{Binding, Fence, Protection};
pub use crate::dirsync_attr_schema_cap_guard::MAX_VALUE_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_APPROVAL_TTL_SECONDS: i64 = 86_400;
pub const MAX_ATTRIBUTES: usize = 3;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Attribute {
    EmployeeId = 1,
    Mail = 2,
    Upn = 4,
}

pub const ALL_ATTRIBUTES: u8 =
    Attribute::EmployeeId as u8 | Attribute::Mail as u8 | Attribute::Upn as u8;

impl Attribute {
    fn parse(name: &str) -> Result<Self, Denial> {
        if name.eq_ignore_ascii_case("employeeId") {
            Ok(Self::EmployeeId)
        } else if name.eq_ignore_ascii_case("mail") {
            Ok(Self::Mail)
        } else if name.eq_ignore_ascii_case("upn") {
            Ok(Self::Upn)
        } else {
            Err(UnknownAttribute)
        }
    }
}

/// Masks use Attribute bits. Use ALL_ATTRIBUTES as the initial immutable_mask
/// to protect all three fields. Removing write access never removes a pin.
/// Limits are inclusive, except that an approval expires at its TTL.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub allowed_mask: u8,
    pub immutable_mask: u8,
    pub max_attributes: usize,
    pub max_value_bytes: usize,
    pub approval_ttl_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.allowed_mask == 0
            || (self.allowed_mask | self.immutable_mask) & !ALL_ATTRIBUTES != 0
            || !(1..=MAX_ATTRIBUTES).contains(&self.max_attributes)
            || !(1..=MAX_VALUE_BYTES).contains(&self.max_value_bytes)
            || !(1..=MAX_APPROVAL_TTL_SECONDS).contains(&self.approval_ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_mask = self.allowed_mask & live.allowed_mask;
        if allowed_mask == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            allowed_mask,
            immutable_mask: self.immutable_mask | live.immutable_mask,
            max_attributes: self.max_attributes.min(live.max_attributes),
            max_value_bytes: self.max_value_bytes.min(live.max_value_bytes),
            approval_ttl_seconds: self.approval_ttl_seconds.min(live.approval_ttl_seconds),
        })
    }
}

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

#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub name: &'a str,
    /// None is an explicit removal. Omit untouched fields entirely.
    pub value: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub target: ActorId,
    pub attributes: &'a [Change<'a>],
}

/// Owner-verified revision. Never reissue an ID or change its issue time
/// within the same (binding, target, attribute).
pub struct Approval {
    pub binding: Binding,
    pub target: ActorId,
    pub attribute: Attribute,
    pub id: u64,
    pub issued_at: i64,
    pub before_sha256: [u8; 32],
    pub after_sha256: [u8; 32],
}

pub struct Pin<'a> {
    pub current_sha256: [u8; 32],
    pub approval: Option<&'a Approval>,
}

/// Complete authoritative snapshot. None requires confirmed absence.
/// A lookup failure must abort the sync before calling the guard.
pub struct Inventory<'a> {
    pub binding: Binding,
    pub target: ActorId,
    pub employee_id: Option<Pin<'a>>,
    pub mail: Option<Pin<'a>>,
    pub upn: Option<Pin<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    EmptyPatch,
    TooManyAttributes,
    UnknownAttribute,
    DisallowedAttribute,
    DuplicateAttribute,
    InvalidValue,
    CannotClear,
    InvalidDigest,
    ApprovalRequired,
    InvalidApproval,
    Replay,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let value = CtOutput::<Sha256>::new(bytes.into());
    if value == CtOutput::new([0; 32].into()) {
        return Err(InvalidDigest);
    }
    Ok(value)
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

struct Spent {
    target: ActorId,
    attribute: Attribute,
    id: u64,
    issued_at: i64,
}

impl Inventory<'_> {
    fn check_change(
        &self,
        attribute: Attribute,
        value: Option<&str>,
        floor: Policy,
        expired_through: i64,
        now: i64,
    ) -> Result<Option<Spent>, Denial> {
        let value = value.filter(|v| !v.is_empty()).ok_or(CannotClear)?;
        if value.len() > floor.max_value_bytes || value.chars().any(forbidden) {
            return Err(InvalidValue);
        }
        let pin = match attribute {
            Attribute::EmployeeId => &self.employee_id,
            Attribute::Mail => &self.mail,
            Attribute::Upn => &self.upn,
        };
        let Some(pin) = pin else {
            return Ok(None);
        };
        let current = digest(pin.current_sha256)?;
        let proposed = digest(Sha256::digest(value.as_bytes()).into())?;
        if current == proposed || floor.immutable_mask & attribute as u8 == 0 {
            return Ok(None);
        }
        let approval = pin.approval.ok_or(ApprovalRequired)?;
        if approval.binding != self.binding
            || approval.target != self.target
            || approval.attribute != attribute
            || approval.id == 0
            || !(0..=now).contains(&approval.issued_at)
            || approval.issued_at <= expired_through
        {
            return Err(InvalidApproval);
        }
        let before = digest(approval.before_sha256)?;
        let after = digest(approval.after_sha256)?;
        if (before != current) | (after != proposed) {
            return Err(InvalidApproval);
        }
        Ok(Some(Spent {
            target: self.target,
            attribute,
            id: approval.id,
            issued_at: approval.issued_at,
        }))
    }
}

pub struct DirSyncAttrImmutablePinGuard {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<Spent>,
}

impl DirSyncAttrImmutablePinGuard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        floor.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless evidence only. Quarantine is transient and grants no access.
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
        self.terminal.map_or(Ok(()), |reason| Err(Fenced(reason)))
    }

    /// Success spends all required approvals together. Use fresh sealed
    /// principals and owner time in Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        inventory: &Inventory<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, inventory, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        inventory: &Inventory<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || inventory.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        let floor = self.held_floor.tighten(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        // Even a transient quarantine must not discard a valid tightening.
        self.held_floor = floor;
        if live.quarantined {
            return Err(Quarantined);
        }
        if request.target != inventory.target {
            return Err(InvalidBinding);
        }
        let expired_through = now
            .checked_sub(floor.approval_ttl_seconds)
            .ok_or(InvalidClock)?;
        // A denied patch cannot revive an expired grant.
        self.last_now = now;
        self.spent.retain(|s| s.issued_at > expired_through);

        if request.attributes.is_empty() {
            return Err(EmptyPatch);
        }
        if request.attributes.len() > floor.max_attributes {
            return Err(TooManyAttributes);
        }
        let mut seen = 0;
        let mut pending = Vec::new();
        pending
            .try_reserve(request.attributes.len())
            .map_err(|_| AllocationFailed)?;
        for change in request.attributes {
            let attribute = Attribute::parse(change.name)?;
            let bit = attribute as u8;
            if floor.allowed_mask & bit == 0 {
                return Err(DisallowedAttribute);
            }
            if seen & bit != 0 {
                return Err(DuplicateAttribute);
            }
            seen |= bit;
            if let Some(spend) =
                inventory.check_change(attribute, change.value, floor, expired_through, now)?
            {
                if self.spent.iter().any(|s| {
                    s.target == spend.target && s.attribute == attribute && s.id == spend.id
                }) {
                    return Err(Replay);
                }
                pending.push(spend);
            }
        }
        if self
            .spent
            .len()
            .checked_add(pending.len())
            .is_none_or(|n| n > MAX_HISTORY)
        {
            return Err(HistoryFull);
        }
        self.spent
            .try_reserve(pending.len())
            .map_err(|_| AllocationFailed)?;
        self.spent.append(&mut pending);
        Ok(())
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

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Approver {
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
        global_write: admin.global_any(&crate::IDENTITY_WRITE),
    }
    .authorize(tenant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncAttrImmutablePinGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 11,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        allowed_mask: ALL_ATTRIBUTES,
        immutable_mask: ALL_ATTRIBUTES,
        max_attributes: MAX_ATTRIBUTES,
        max_value_bytes: 32,
        approval_ttl_seconds: 60,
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
    const MAIL: Change<'static> = Change {
        name: "mail",
        value: Some("new"),
    };
    const UPN: Change<'static> = Change {
        name: "upn",
        ..MAIL
    };
    const EMPLOYEE: Change<'static> = Change {
        name: "employeeId",
        ..MAIL
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn sha(value: &str) -> [u8; 32] {
        Sha256::digest(value.as_bytes()).into()
    }

    fn pin(approval: Option<&Approval>) -> Pin<'_> {
        Pin {
            current_sha256: sha("old"),
            approval,
        }
    }

    fn inventory() -> Inventory<'static> {
        Inventory {
            binding: BINDING,
            target: ActorId::new(42).unwrap(),
            employee_id: Some(pin(None)),
            mail: Some(pin(None)),
            upn: Some(pin(None)),
        }
    }

    fn approval() -> Approval {
        Approval {
            binding: BINDING,
            target: inventory().target,
            attribute: Attribute::Mail,
            id: 1,
            issued_at: 0,
            before_sha256: sha("old"),
            after_sha256: sha("new"),
        }
    }

    fn request<'a>(attributes: &'a [Change<'a>]) -> Request<'a> {
        Request {
            binding: BINDING,
            target: inventory().target,
            attributes,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(
        g: &mut Guard,
        live: Live,
        inv: &Inventory<'_>,
        attrs: &[Change<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        let request = Request {
            target: inv.target,
            ..request(attrs)
        };
        g.check_with(live, request, inv, now, allow)
    }

    #[test]
    fn binding_precedes_every_fence_and_foreign_events_never_latch() {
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
        let terminal = Live {
            revoked: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                connector_id: 1,
                ..BINDING
            },
            Binding {
                generation: Generation(1),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request {
                binding,
                ..request(&[])
            };
            let other = Inventory {
                binding,
                ..inventory()
            };
            for live in [
                terminal,
                Live {
                    quarantined: true,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.check_with(live, foreign, &inventory(), -1, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.check_with(live, request(&[]), &other, -1, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(Live { binding, ..live }), Err(InvalidBinding));
                assert_eq!(g.observe(LIVE), Ok(()));
            }
            assert_eq!(
                g.check_with(terminal, request(&[]), &inventory(), -1, |_| unreachable!()),
                Err(Fenced(Fence::Revoked))
            );
            assert_eq!(
                g.check_with(LIVE, foreign, &inventory(), 0, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(Live { binding, ..LIVE }), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_observations_upgrade_only_in_priority_order() {
        let mut g = guard();
        let revoked = Live {
            revoked: true,
            quarantined: true,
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
        for (live, reason) in [
            (revoked, Fence::Revoked),
            (disabled, Fence::Disabled),
            (compromised, Fence::Compromised),
            (
                Live {
                    protection: Some(Protection::Locked),
                    ..compromised
                },
                Fence::Locked,
            ),
            (
                Live {
                    protection: Some(Protection::Immutable),
                    ..compromised
                },
                Fence::Immutable,
            ),
            (
                Live {
                    protection: Some(Protection::LegalHold),
                    ..compromised
                },
                Fence::LegalHold,
            ),
        ] {
            assert_eq!(guard().observe(live), Err(Fenced(reason)));
            assert_eq!(g.observe(live), Err(Fenced(reason)));
            assert_eq!(g.observe(revoked), Err(Fenced(reason)));
            assert_eq!(g.observe(LIVE), Err(Fenced(reason)));
        }
    }

    #[test]
    fn authority_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let quarantined = Live {
            quarantined: true,
            ..LIVE
        };
        let invalid = Live {
            policy: Policy {
                allowed_mask: 0,
                ..POLICY
            },
            ..LIVE
        };
        let other = Inventory {
            target: ActorId::new(5).unwrap(),
            ..inventory()
        };
        for live in [LIVE, quarantined, invalid] {
            assert_eq!(
                g.check_with(live, request(&[]), &other, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(quarantined), Ok(()));
        assert_eq!(
            check(&mut g, quarantined, &inventory(), &[], 0),
            Err(Quarantined)
        );
        assert_eq!(
            g.check_with(LIVE, request(&[MAIL]), &other, 0, allow),
            Err(InvalidBinding)
        );
        assert_eq!(
            check(&mut g, LIVE, &inventory(), &[MAIL], 0),
            Err(ApprovalRequired)
        );
    }

    #[test]
    fn exact_repeats_and_confirmed_first_writes_need_no_approval() {
        let mut g = guard();
        let empty = Inventory {
            employee_id: None,
            mail: None,
            upn: None,
            ..inventory()
        };
        let changes = [EMPLOYEE, MAIL, UPN];
        assert_eq!(check(&mut g, LIVE, &empty, &changes, 0), Ok(()));
        for change in changes {
            let repeat = Change {
                value: Some("old"),
                ..change
            };
            assert_eq!(check(&mut g, LIVE, &inventory(), &[repeat], 0), Ok(()));
            for value in [Some("OLD"), Some("new")] {
                let edit = Change { value, ..change };
                assert_eq!(
                    check(&mut g, LIVE, &inventory(), &[edit], 0),
                    Err(ApprovalRequired)
                );
            }
            for value in [None, Some("")] {
                let clear = Change { value, ..change };
                assert_eq!(
                    check(&mut g, LIVE, &inventory(), &[clear], 0),
                    Err(CannotClear)
                );
            }
        }
        assert!(g.spent.is_empty());
    }

    #[test]
    fn closed_names_duplicates_and_bounded_utf8_values() {
        let mut g = guard();
        let inv = Inventory {
            mail: None,
            ..inventory()
        };
        assert_eq!(check(&mut g, LIVE, &inv, &[], 0), Err(EmptyPatch));
        assert_eq!(
            check(&mut g, LIVE, &inv, &[MAIL; 4], 0),
            Err(TooManyAttributes)
        );
        for name in [
            "dn",
            "mail;binary",
            "mail ",
            "mail.value",
            "ma\u{fe00}il",
            "",
        ] {
            assert_eq!(
                check(&mut g, LIVE, &inv, &[Change { name, ..MAIL }], 0),
                Err(UnknownAttribute)
            );
        }
        let alias = Change {
            name: "MaIL",
            ..MAIL
        };
        assert_eq!(
            check(&mut g, LIVE, &inv, &[MAIL, alias], 0),
            Err(DuplicateAttribute)
        );
        let exact = "é".repeat(16);
        let long = format!("{exact}x");
        for (value, expected) in [(exact, Ok(())), (long, Err(InvalidValue))] {
            let change = Change {
                value: Some(&value),
                ..MAIL
            };
            assert_eq!(check(&mut g, LIVE, &inv, &[change], 0), expected);
        }
    }

    #[test]
    fn invisible_values_and_diagnostics_never_pass_directory_text() {
        let mut g = guard();
        let inv = Inventory {
            mail: None,
            ..inventory()
        };
        for invalid in [
            '\0',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            ' ',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("cn=private{invalid},ou=hidden");
            let edit = Change {
                value: Some(&value),
                ..MAIL
            };
            let result = check(&mut g, LIVE, &inv, &[edit], 0);
            assert_eq!(result, Err(InvalidValue));
            assert_eq!(format!("{result:?}"), "Err(InvalidValue)");
        }
    }

    #[test]
    fn approvals_are_specific_to_the_exact_transition_and_scope() {
        let mut g = guard();
        for bad in [
            Approval {
                binding: Binding {
                    connector_id: 55,
                    ..BINDING
                },
                ..approval()
            },
            Approval {
                target: ActorId::new(3).unwrap(),
                ..approval()
            },
            Approval {
                attribute: Attribute::Upn,
                ..approval()
            },
            Approval {
                before_sha256: sha("wrong"),
                ..approval()
            },
            Approval {
                after_sha256: sha("wrong"),
                ..approval()
            },
            Approval {
                id: 0,
                ..approval()
            },
            Approval {
                issued_at: -1,
                ..approval()
            },
            Approval {
                issued_at: 1,
                ..approval()
            },
        ] {
            let inv = Inventory {
                mail: Some(pin(Some(&bad))),
                ..inventory()
            };
            assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 0), Err(InvalidApproval));
        }
        for bad in [
            Approval {
                before_sha256: [0; 32],
                ..approval()
            },
            Approval {
                after_sha256: [0; 32],
                ..approval()
            },
        ] {
            let inv = Inventory {
                mail: Some(pin(Some(&bad))),
                ..inventory()
            };
            assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 0), Err(InvalidDigest));
        }
        let inv = Inventory {
            mail: Some(Pin {
                current_sha256: [0; 32],
                approval: None,
            }),
            ..inventory()
        };
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 0), Err(InvalidDigest));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn approval_consumption_is_atomic_isolated_and_expires() {
        let mut g = guard();
        let mail = approval();
        let upn = Approval {
            attribute: Attribute::Upn,
            ..approval()
        };
        let mut inv = Inventory {
            mail: Some(pin(Some(&mail))),
            ..inventory()
        };
        assert_eq!(
            check(&mut g, LIVE, &inv, &[MAIL, UPN], 0),
            Err(ApprovalRequired)
        );
        assert_eq!(
            check(&mut g, LIVE, &inv, &[MAIL, MAIL], 0),
            Err(DuplicateAttribute)
        );
        assert!(g.spent.is_empty());
        inv.upn = Some(pin(Some(&upn)));
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL, UPN], 0), Ok(()));
        assert_eq!(g.spent.len(), 2);
        let other = Approval {
            target: ActorId::new(10).unwrap(),
            issued_at: 1,
            ..approval()
        };
        let second = Inventory {
            target: other.target,
            mail: Some(pin(Some(&other))),
            ..inventory()
        };
        assert_eq!(check(&mut g, LIVE, &second, &[MAIL], 1), Ok(()));
        for change in [UPN, MAIL] {
            assert_eq!(check(&mut g, LIVE, &inv, &[change], 59), Err(Replay));
        }
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 60), Err(InvalidApproval));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, LIVE, &second, &[MAIL], 60), Err(Replay));
        assert_eq!(
            check(&mut g, LIVE, &second, &[MAIL], 61),
            Err(InvalidApproval)
        );
        assert!(g.spent.is_empty());
    }

    #[test]
    fn full_history_refuses_new_approvals_until_expiry_without_eviction() {
        let mut g = guard();
        let grant = Approval {
            issued_at: 1,
            ..approval()
        };
        let inv = Inventory {
            mail: Some(pin(Some(&grant))),
            ..inventory()
        };
        for id in 1..=MAX_HISTORY {
            g.spent.push(Spent {
                target: inv.target,
                attribute: Attribute::Upn,
                id: u64::try_from(id).unwrap(),
                issued_at: 0,
            });
        }
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 59), Err(HistoryFull));
        assert_eq!(g.spent.len(), MAX_HISTORY);
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 60), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn quarantine_lifts_but_tighter_pins_survive() {
        let initial = Policy {
            immutable_mask: Attribute::Upn as u8,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, initial).unwrap();
        let quarantine = Live {
            quarantined: true,
            ..LIVE
        };
        let stale = Live {
            policy: initial,
            ..LIVE
        };
        assert_eq!(
            check(&mut g, quarantine, &inventory(), &[MAIL], 0),
            Err(Quarantined)
        );
        assert_eq!(
            check(&mut g, stale, &inventory(), &[MAIL], 0),
            Err(ApprovalRequired)
        );
    }

    #[test]
    fn stale_looser_policy_cannot_unpin_or_expand_any_limit() {
        let initial = Policy {
            immutable_mask: Attribute::Upn as u8,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, initial).unwrap();
        let stale = Live {
            policy: initial,
            ..LIVE
        };
        let tight = Policy {
            immutable_mask: Attribute::Mail as u8,
            allowed_mask: Attribute::Mail as u8 | Attribute::Upn as u8,
            max_attributes: 1,
            max_value_bytes: 3,
            approval_ttl_seconds: 2,
        };
        let live = Live {
            policy: tight,
            ..LIVE
        };
        let inv = inventory();
        assert_eq!(check(&mut g, stale, &inv, &[MAIL], 0), Ok(()));
        assert_eq!(check(&mut g, live, &inv, &[MAIL], 1), Err(ApprovalRequired));
        for change in [MAIL, UPN] {
            assert_eq!(
                check(&mut g, stale, &inv, &[change], 1),
                Err(ApprovalRequired)
            );
        }
        assert_eq!(
            check(&mut g, stale, &inv, &[EMPLOYEE], 1),
            Err(DisallowedAttribute)
        );
        assert_eq!(
            check(&mut g, stale, &inv, &[UPN, MAIL], 1),
            Err(TooManyAttributes)
        );
        let long = Change {
            value: Some("long"),
            ..MAIL
        };
        assert_eq!(check(&mut g, stale, &inv, &[long], 1), Err(InvalidValue));
        let grant = approval();
        let inv = Inventory {
            mail: Some(pin(Some(&grant))),
            ..inv
        };
        assert_eq!(check(&mut g, stale, &inv, &[MAIL], 2), Err(InvalidApproval));
        assert!(
            g.held_floor
                == Policy {
                    immutable_mask: tight.allowed_mask,
                    ..tight
                }
        );
    }

    #[test]
    fn disjoint_intersection_bad_policy_and_bad_clock_leave_all_state_intact() {
        let mut g = guard();
        let grant = approval();
        let inv = Inventory {
            mail: Some(pin(Some(&grant))),
            ..inventory()
        };
        let held = Policy {
            allowed_mask: Attribute::Mail as u8,
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: held,
                    ..LIVE
                },
                &inv,
                &[MAIL],
                1
            ),
            Ok(())
        );
        let tighter = Policy {
            max_value_bytes: 1,
            approval_ttl_seconds: 1,
            ..POLICY
        };
        let disjoint = Policy {
            allowed_mask: Attribute::Upn as u8,
            ..tighter
        };
        assert_eq!(disjoint.validate(), Ok(()));
        for policy in [
            disjoint,
            Policy {
                allowed_mask: 0,
                ..tighter
            },
            Policy {
                allowed_mask: u8::MAX,
                ..tighter
            },
            Policy {
                immutable_mask: u8::MAX,
                ..tighter
            },
            Policy {
                max_attributes: 0,
                ..tighter
            },
            Policy {
                max_attributes: usize::MAX,
                ..tighter
            },
            Policy {
                max_value_bytes: 0,
                ..tighter
            },
            Policy {
                max_value_bytes: usize::MAX,
                ..tighter
            },
            Policy {
                approval_ttl_seconds: 0,
                ..tighter
            },
            Policy {
                approval_ttl_seconds: i64::MAX,
                ..tighter
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, &inv, &[MAIL], 70),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: tighter,
                        ..LIVE
                    },
                    &inv,
                    &[MAIL],
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, LIVE, &inv, &[MAIL], 1), Err(Replay));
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

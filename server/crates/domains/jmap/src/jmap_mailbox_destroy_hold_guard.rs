//! RFC 8621 Mailbox/set destroy preflight. Serialize one guard per verified
//! binding across transports. Restore durable fences before use and recheck
//! the entire batch under the writer's lock. Only the reducer commits deletes.
#![forbid(unsafe_code)]

pub use crate::jmap_mailbox_set_acl_guard::{Binding, Role, MAX_CHANGES};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_REPLAYS: usize = 1024;
const MAX_REPLAY_SECS: i64 = 86_400;

pub const fn role_bit(role: Role) -> u8 {
    match role {
        Role::Inbox => 1,
        Role::Sent => 2,
        Role::Drafts => 4,
        Role::Archive => 8,
        Role::Trash => 16,
        Role::Junk => 32,
    }
}

pub const ALL_ROLES: u8 = 0b11_1111;

/// The intersection tracks policy agreement across refreshes. All six
/// system roles remain unconditionally protected, even outside that mask.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub protected_roles: u8,
    pub max_destroy: usize,
    pub allow_remove_emails: bool,
    /// Fixed for this generation so existing keys cannot expire early.
    pub replay_secs: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || self.protected_roles == 0
            || self.protected_roles & !ALL_ROLES != 0
            || !(1..=MAX_CHANGES).contains(&self.max_destroy)
            || !(1..=MAX_REPLAY_SECS).contains(&self.replay_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let protected_roles = self.protected_roles & live.protected_roles;
        if protected_roles == 0 || live.replay_secs != self.replay_secs {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            protected_roles,
            max_destroy: self.max_destroy.min(live.max_destroy),
            allow_remove_emails: self.allow_remove_emails && live.allow_remove_emails,
            ..self
        })
    }
}

/// Authoritative per-target facts. Resolve roles from stored metadata.
/// Include inherited and item holds, and children surviving the batch.
#[derive(Clone, Copy)]
pub struct Mailbox {
    pub binding: Binding,
    pub id: i64,
    pub role: Option<Role>,
    pub legal_hold: bool,
    pub retention_locked: bool,
    pub has_surviving_child: bool,
    pub email_count: u64,
}

/// Report binding-wide terminal facts even on partial reads. Supply exactly
/// one row per requested ID, or None for incomplete or ambiguous evidence
/// (including unknown roles, counts, holds, locks or write rights).
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub retention_locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub mailboxes: Option<&'a [Mailbox]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Original decimal JMAP IDs before coercion or deduplication.
    pub destroy: &'a [&'a str],
    /// RFC 8621 onDestroyRemoveEmails, omitted means false.
    pub remove_emails: bool,
    /// Server-derived operation key, stable across retries of this batch.
    pub operation_sha256: Digest,
}

/// Internal reasons only. Return a uniform refusal outside the trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidKey,
    Replay,
    Capacity,
    InvalidMailbox,
    TooManyChanges,
    ProtectedRole,
    HasChild,
    NotEmpty,
    RemovalForbidden,
}

// Exact system column of admin-identity's private PERM_CLASSES, including
// shared grants. The parity test below checks this projection.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

/// Fresh principals from the same admission. An admin override still needs
/// mailbox mutation authority and cannot bypass any preservation rules.
pub struct Proof<'a> {
    pub user: &'a UserPrincipal,
    pub mailbox: &'a MailboxPrincipal,
    pub admin: Option<&'a AdminPrincipal>,
}

#[derive(Clone, Copy)]
struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_delete: bool,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct: bool,
    can_mutate: bool,
    owner: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Proof<'a>> for Access<'a> {
    fn from(proof: Proof<'a>) -> Self {
        let Proof {
            user,
            mailbox,
            admin,
        } = proof;
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            can_mutate: mailbox.authority().can_mutate(),
            owner: mailbox.authority().is_owner(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
                global_delete: admin.global_any(&["users.delete"]),
            }),
        }
    }
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || !self.can_mutate
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let Some(admin) = self.admin else {
            return self.owner.then_some(()).ok_or(Denial::Forbidden);
        };
        // A second role could supply unconfined reach to an OU-bound grant.
        let tenant = binding.tenant_id;
        if admin.actor != self.user
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global_delete
            || admin
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || admin.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !admin.permissions.contains("users.delete")
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

struct Replay {
    key: Pin,
    expires_at: i64,
}

pub struct MailboxDestroyHoldGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<Replay>,
}

impl MailboxDestroyHoldGuard {
    /// Provision from trusted tenant policy independently of the request.
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        policy.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless delivery of binding-wide terminal evidence. A stronger
    /// reason supersedes an earlier one. Success grants no authority.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.retention_locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn admit(
        &mut self,
        proof: Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(proof, live, request, now)
    }

    fn check<'a>(
        &mut self,
        access: impl Into<Access<'a>>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        access.into().authorize(self.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_TIME).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(policy.replay_secs)
            .ok_or(Denial::InvalidClock)?;
        // Only valid, authorized observations tighten subsequent attempts.
        self.held_floor = policy;
        self.last_now = now;
        self.replays.retain(|entry| entry.expires_at > now);

        let key = Pin::new(request.operation_sha256.0.into());
        if key == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidKey);
        }
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        validate_batch(policy, request, live.mailboxes)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push(Replay { key, expires_at });
        Ok(())
    }
}

fn validate_batch(
    policy: Policy,
    request: Request<'_>,
    mailboxes: Option<&[Mailbox]>,
) -> Result<(), Denial> {
    use Denial::*;
    let count = request.destroy.len();
    if count > policy.max_destroy {
        return Err(TooManyChanges);
    }
    let rows = mailboxes.ok_or(InvalidMailbox)?;
    if count == 0 || rows.len() != count {
        return Err(InvalidMailbox);
    }

    // Exact one-to-one coverage, independent of storage order. Removing
    // each ID once rejects duplicate request IDs and missing targets.
    let mut targets = HashSet::new();
    targets.try_reserve(count).map_err(|_| Capacity)?;
    for row in rows {
        if row.binding != request.binding {
            return Err(BindingMismatch);
        }
        if row.id <= 0 || !targets.insert(row.id) {
            return Err(InvalidMailbox);
        }
    }
    for &raw in request.destroy {
        if !(1..=19).contains(&raw.len())
            || raw.starts_with('0')
            || !raw.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(InvalidMailbox);
        }
        let id = raw.parse::<i64>().map_err(|_| InvalidMailbox)?;
        if !targets.remove(&id) {
            return Err(InvalidMailbox);
        }
    }

    // Check preservation across the whole batch before considering removal.
    if rows.iter().any(|m| m.legal_hold) {
        return Err(LegalHold);
    }
    if rows.iter().any(|m| m.retention_locked) {
        return Err(Locked);
    }
    if rows.iter().any(|m| m.role.is_some()) {
        return Err(ProtectedRole);
    }
    if rows.iter().any(|m| m.has_surviving_child) {
        return Err(HasChild);
    }
    if request.remove_emails && !policy.allow_remove_emails {
        return Err(RemovalForbidden);
    }
    if !request.remove_emails && rows.iter().any(|m| m.email_count != 0) {
        return Err(NotEmpty);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: MailboxId::new(8).unwrap(),
            user_id: ActorId::new(9).unwrap(),
            generation: Generation(10),
        }
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 7,
            protected_roles: ALL_ROLES,
            max_destroy: MAX_CHANGES,
            allow_remove_emails: true,
            replay_secs: 10,
        }
    }

    fn guard() -> MailboxDestroyHoldGuard {
        MailboxDestroyHoldGuard::new(binding(), policy()).unwrap()
    }

    fn owner() -> Access<'static> {
        let b = binding();
        Access {
            user: (b.user_id, b.generation),
            domain: Some(b.tenant_id),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct: true,
            can_mutate: true,
            owner: true,
            admin: None,
        }
    }

    fn folder(id: i64) -> Mailbox {
        Mailbox {
            binding: binding(),
            id,
            role: None,
            legal_hold: false,
            retention_locked: false,
            has_surviving_child: false,
            email_count: 0,
        }
    }

    fn live(rows: &[Mailbox]) -> Live<'_> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            retention_locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(policy()),
            mailboxes: Some(rows),
        }
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            destroy: &["1"],
            remove_emails: false,
            operation_sha256: Digest([key; 32]),
        }
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxDestroyHoldGuard::new(bad, policy()).err(),
                Some(BindingMismatch)
            );
        }
        let held = Live {
            legal_hold: true,
            ..live(&[])
        };
        let quarantined = Live {
            quarantined: true,
            ..live(&[])
        };
        for foreign in [
            Binding { tenant_id: 4, ..b },
            Binding {
                account_id: MailboxId::new(4).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let wrong = Request {
                binding: foreign,
                ..request(1)
            };
            let other = Live {
                binding: foreign,
                ..held
            };
            assert_eq!(g.check(owner(), held, wrong, 0), Err(BindingMismatch));
            assert_eq!(
                g.check(owner(), quarantined, wrong, 0),
                Err(BindingMismatch)
            );
            assert_eq!(g.check(owner(), other, request(1), 0), Err(BindingMismatch));
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(g.terminal, None);
            assert_eq!(g.observe(held), Err(LegalHold));
            assert_eq!(g.check(owner(), live(&[]), wrong, 0), Err(BindingMismatch));
            assert_eq!(g.observe(other), Err(BindingMismatch));
        }
    }

    #[test]
    fn stronger_evidence_upgrades_even_without_access_policy_or_clock() {
        let mut g = guard();
        let mut facts = Live {
            policy: None,
            mailboxes: None,
            quarantined: true,
            disabled: true,
            ..live(&[])
        };
        let denied = Access {
            direct: false,
            ..owner()
        };
        assert_eq!(g.check(denied, facts, request(1), -1), Err(Disabled));
        facts.revoked = true;
        assert_eq!(g.observe(facts), Err(Revoked));
        facts.compromised = true;
        assert_eq!(g.observe(facts), Err(Compromised));
        facts.retention_locked = true;
        assert_eq!(g.observe(facts), Err(Locked));
        facts.immutable = true;
        assert_eq!(g.observe(facts), Err(Immutable));
        facts.legal_hold = true;
        assert_eq!(g.check(denied, facts, request(1), i64::MAX), Err(LegalHold));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live(&[])
            }),
            Err(LegalHold)
        );
        assert_eq!(
            g.check(owner(), live(&[folder(1)]), request(1), 0),
            Err(LegalHold)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn direct_access_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let bad = Live {
            policy: None,
            mailboxes: None,
            ..live(&[])
        };
        let quarantine = Live {
            quarantined: true,
            ..bad
        };
        for access in [
            Access {
                direct: false,
                ..owner()
            },
            Access {
                can_mutate: false,
                ..owner()
            },
            Access {
                owner: false,
                ..owner()
            },
            Access {
                domain: None,
                ..owner()
            },
            Access {
                domain: Some(4),
                ..owner()
            },
            Access {
                account: MailboxId::new(1).unwrap(),
                ..owner()
            },
            Access {
                user: (binding().user_id, Generation(1)),
                ..owner()
            },
            Access {
                mailbox_actor: (ActorId::new(1).unwrap(), binding().generation),
                ..owner()
            },
        ] {
            for facts in [quarantine, bad, live(&[])] {
                assert_eq!(g.check(access, facts, request(1), -1), Err(Forbidden));
            }
        }
        assert_eq!(
            g.check(owner(), quarantine, request(1), -1),
            Err(Quarantined)
        );
        assert_eq!(g.check(owner(), live(&[folder(1)]), request(1), 0), Ok(()));
    }

    #[test]
    fn permission_projection_matches_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn admin_needs_one_local_unconfined_system_role_and_exact_permission() {
        fn set(keys: &[&str]) -> BTreeSet<String> {
            keys.iter().map(|k| k.to_string()).collect()
        }
        let valid = Admin {
            actor: owner().user,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&set(&["system"])),
            permissions: &set(&["users.delete", "users.read"]),
            global_delete: false,
        };
        let delegate = Access {
            owner: false,
            admin: Some(valid),
            ..owner()
        };
        assert_eq!(delegate.authorize(binding()), Ok(()));
        assert_eq!(
            Access {
                can_mutate: false,
                ..delegate
            }
            .authorize(binding()),
            Err(Forbidden)
        );
        assert_eq!(
            Access {
                domain: None,
                ..delegate
            }
            .authorize(binding()),
            Err(Forbidden)
        );
        let held = Mailbox {
            legal_hold: true,
            ..folder(1)
        };
        assert_eq!(
            guard().check(delegate, live(&[held]), request(1), 0),
            Err(LegalHold)
        );
        for invalid in [
            Admin {
                actor: (binding().user_id, Generation(1)),
                ..valid
            },
            Admin {
                admin_scope: None,
                ..valid
            },
            Admin {
                admin_scope: Some(8),
                ..valid
            },
            Admin { roles: 0, ..valid },
            Admin { roles: 2, ..valid },
            Admin {
                unconfined: false,
                ..valid
            },
            Admin {
                global_delete: true,
                ..valid
            },
            Admin {
                classes: None,
                ..valid
            },
            Admin {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Admin {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Admin {
                permissions: &set(&["users.create"]),
                ..valid
            },
            Admin {
                permissions: &set(&["users.delete", "users.impersonate"]),
                ..valid
            },
            Admin {
                permissions: &set(&["users.delete", "security.write"]),
                ..valid
            },
            Admin {
                permissions: &set(&["users.delete", "users.delete.extra"]),
                ..valid
            },
        ] {
            let access = Access {
                admin: Some(invalid),
                ..owner()
            };
            let facts = Live {
                quarantined: true,
                policy: None,
                ..live(&[])
            };
            assert_eq!(guard().check(access, facts, request(1), -1), Err(Forbidden));
        }
        let all = Access {
            admin: Some(Admin {
                permissions: &set(SYSTEM_PERMISSIONS),
                ..valid
            }),
            ..delegate
        };
        assert_eq!(all.authorize(binding()), Ok(()));
    }

    #[test]
    fn disjoint_refresh_cannot_wedge_the_floor_clock_or_replay_cache() {
        let mut g = guard();
        let rows = [folder(1)];
        let refresh = |protected_roles| Live {
            policy: Some(Policy {
                protected_roles,
                ..policy()
            }),
            ..live(&rows)
        };
        let inbox = role_bit(Role::Inbox);
        let sent = role_bit(Role::Sent);
        let junk = role_bit(Role::Junk);
        assert_eq!(
            g.check(owner(), refresh(inbox | sent), request(1), 1),
            Ok(())
        );
        assert_eq!(
            g.check(owner(), refresh(sent | junk), request(2), 2),
            Ok(())
        );
        assert_eq!(
            g.check(owner(), refresh(inbox | junk), request(3), 100),
            Err(InvalidPolicy)
        );
        assert_eq!(g.held_floor.protected_roles, sent);
        assert_eq!(g.last_now, 2);
        assert_eq!(g.replays.len(), 2);
        assert_eq!(g.check(owner(), refresh(sent), request(1), 3), Err(Replay));
        assert_eq!(g.check(owner(), refresh(sent), request(3), 3), Ok(()));
    }

    #[test]
    fn invalid_policy_or_time_never_advances_state() {
        let mut g = guard();
        let rows = [folder(1)];
        let facts = live(&rows);
        for invalid in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..policy()
            }),
            Some(Policy {
                protected_roles: 0,
                ..policy()
            }),
            Some(Policy {
                protected_roles: 0xff,
                ..policy()
            }),
            Some(Policy {
                max_destroy: 0,
                ..policy()
            }),
            Some(Policy {
                max_destroy: MAX_CHANGES + 1,
                ..policy()
            }),
            Some(Policy {
                replay_secs: 11,
                ..policy()
            }),
            Some(Policy {
                replay_secs: i64::MAX,
                ..policy()
            }),
        ] {
            assert_eq!(
                g.check(
                    owner(),
                    Live {
                        policy: invalid,
                        ..facts
                    },
                    request(1),
                    100
                ),
                Err(InvalidPolicy)
            );
        }
        let tightened = Live {
            policy: Some(Policy {
                max_destroy: 1,
                protected_roles: 1,
                ..policy()
            }),
            ..facts
        };
        for now in [-1, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(owner(), tightened, request(1), now),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.held_floor.protected_roles, ALL_ROLES);
        assert_eq!(g.held_floor.max_destroy, MAX_CHANGES);
        assert_eq!(g.last_now, 0);
        assert!(g.replays.is_empty());
        assert_eq!(g.check(owner(), facts, request(1), 1), Ok(()));
        assert_eq!(
            g.check(owner(), tightened, request(2), 0),
            Err(InvalidClock)
        );
        assert_eq!(g.held_floor.max_destroy, MAX_CHANGES);
    }

    #[test]
    fn remove_emails_never_overrides_preservation_or_surviving_children() {
        let full = Mailbox {
            email_count: u64::MAX,
            ..folder(1)
        };
        let mut g = guard();
        for remove_emails in [false, true] {
            let req = Request {
                destroy: &["1", "2"],
                remove_emails,
                ..request(1)
            };
            let locked = Mailbox {
                retention_locked: true,
                ..folder(2)
            };
            let held = Mailbox {
                legal_hold: true,
                ..locked
            };
            let parent = Mailbox {
                has_surviving_child: true,
                ..folder(2)
            };
            assert_eq!(
                g.check(owner(), live(&[full, held]), req, 0),
                Err(LegalHold)
            );
            assert_eq!(g.check(owner(), live(&[locked, full]), req, 0), Err(Locked));
            assert_eq!(
                g.check(owner(), live(&[full, parent]), req, 0),
                Err(HasChild)
            );
        }
        assert_eq!(
            g.check(owner(), live(&[full]), request(1), 0),
            Err(NotEmpty)
        );
        let remove = Request {
            remove_emails: true,
            ..request(1)
        };
        assert_eq!(g.check(owner(), live(&[full]), remove, 0), Ok(()));
        let restricted = Live {
            policy: Some(Policy {
                allow_remove_emails: false,
                max_destroy: 1,
                ..policy()
            }),
            ..live(&[])
        };
        let next = Request {
            remove_emails: true,
            ..request(2)
        };
        assert_eq!(g.check(owner(), restricted, next, 1), Err(InvalidMailbox));
        assert_eq!(
            g.check(owner(), live(&[full]), next, 1),
            Err(RemovalForbidden)
        );
        let batch = Request {
            destroy: &["1", "2"],
            ..request(2)
        };
        assert_eq!(
            g.check(owner(), live(&[folder(2), folder(1)]), batch, 1),
            Err(TooManyChanges)
        );
        assert_eq!(
            guard().check(owner(), live(&[folder(2), folder(1)]), batch, 1),
            Ok(())
        );
    }

    #[test]
    fn no_policy_can_unprotect_a_system_role() {
        let mut mask = 0;
        for role in [
            Role::Inbox,
            Role::Sent,
            Role::Drafts,
            Role::Archive,
            Role::Trash,
            Role::Junk,
        ] {
            mask |= role_bit(role);
            let rows = [Mailbox {
                role: Some(role),
                ..folder(1)
            }];
            let facts = Live {
                policy: Some(Policy {
                    protected_roles: ALL_ROLES & !role_bit(role),
                    ..policy()
                }),
                ..live(&rows)
            };
            for remove_emails in [false, true] {
                let req = Request {
                    remove_emails,
                    ..request(1)
                };
                assert_eq!(guard().check(owner(), facts, req, 0), Err(ProtectedRole));
            }
        }
        assert_eq!(mask, ALL_ROLES);
    }

    #[test]
    fn exact_bounded_inventory_and_canonical_ids_only() {
        let mut g = guard();
        let rows = [folder(1)];
        for raw in [
            "",
            "0",
            "01",
            "-0.0",
            "+1",
            " 1",
            "1\u{c}",
            "1\u{a0}",
            "1\u{3000}",
            "1\u{115f}",
            "1\u{1160}",
            "1\u{3164}",
            "1\u{ffa0}",
            "1\u{fe00}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{e01ef}",
            "9223372036854775808",
            "10000000000000000000",
        ] {
            let req = Request {
                destroy: &[raw],
                ..request(1)
            };
            assert_eq!(g.check(owner(), live(&rows), req, 0), Err(InvalidMailbox));
        }
        let batch = Request {
            destroy: &["1", "2"],
            ..request(1)
        };
        for inventory in [
            None,
            Some(&rows[..]),
            Some(&[folder(1), folder(1)][..]),
            Some(&[folder(1), folder(3)][..]),
        ] {
            let facts = Live {
                mailboxes: inventory,
                ..live(&[])
            };
            assert_eq!(g.check(owner(), facts, batch, 0), Err(InvalidMailbox));
        }
        let dup = Request {
            destroy: &["1", "1"],
            ..batch
        };
        assert_eq!(
            g.check(owner(), live(&[folder(1), folder(2)]), dup, 0),
            Err(InvalidMailbox)
        );
        let foreign = Mailbox {
            binding: Binding {
                tenant_id: 8,
                ..binding()
            },
            legal_hold: true,
            ..folder(1)
        };
        assert_eq!(
            g.check(owner(), live(&[foreign]), request(1), 0),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.check(
                owner(),
                live(&[]),
                Request {
                    destroy: &[],
                    ..batch
                },
                0
            ),
            Err(InvalidMailbox)
        );
        let excess = Request {
            destroy: &["1"; MAX_CHANGES + 1],
            ..batch
        };
        assert_eq!(g.check(owner(), live(&[]), excess, 0), Err(TooManyChanges));
        assert!(g.replays.is_empty());
    }

    #[test]
    fn replay_is_per_operation_and_expiry_reclaims_a_full_cache() {
        let mut g = guard();
        let rows = [folder(1)];
        let facts = live(&rows);
        assert_eq!(g.check(owner(), facts, request(0), 0), Err(InvalidKey));
        assert_eq!(g.check(owner(), facts, request(1), 0), Ok(()));
        assert_eq!(g.check(owner(), facts, request(1), 1), Err(Replay));
        assert_eq!(g.check(owner(), facts, request(2), 1), Ok(()));
        assert_eq!(g.check(owner(), facts, request(1), 10), Ok(()));
        assert_eq!(g.check(owner(), facts, request(2), 10), Err(Replay));
        for n in 2..MAX_REPLAYS {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            let req = Request {
                operation_sha256: Digest(bytes),
                ..request(1)
            };
            assert_eq!(g.check(owner(), facts, req, 10), Ok(()));
        }
        assert_eq!(g.check(owner(), facts, request(3), 10), Err(Capacity));
        assert_eq!(g.check(owner(), facts, request(3), 11), Ok(()));
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(g.check(owner(), facts, request(4), 21), Ok(()));
        assert_eq!(g.replays.len(), 1);
    }
}

//! RFC 8621 Email/set destroy preflight. Serialize one guard per verified
//! binding across transports. Restore durable fences before use. The writer
//! must recheck the same targets, grants and protections under lock before
//! committing the whole batch. Admission consumes the key even on an unknown
//! commit outcome. Resolve that outcome through the durable receipt.
#![forbid(unsafe_code)]

pub use crate::email_set_batch_cap_guard::MAX_OBJECTS;
pub use crate::jmap_mailbox_destroy_hold_guard::{Binding, Proof};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_REPLAYS: usize = 1024;
const MAX_REPLAY_SECS: i64 = 86_400;

pub const DRAFT: u8 = 1;
pub const NON_DRAFT: u8 = 2;
pub const ALL_KINDS: u8 = DRAFT | NON_DRAFT;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_destroy: usize,
    /// Nonempty subset of DRAFT and NON_DRAFT, based on stored keywords.
    pub allowed_kinds: u8,
    pub allow_admin_purge: bool,
    /// Minimum time to remember a successful admission, in seconds.
    pub replay_secs: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_OBJECTS).contains(&self.max_destroy)
            || self.allowed_kinds == 0
            || self.allowed_kinds & !ALL_KINDS != 0
            || !(1..=MAX_REPLAY_SECS).contains(&self.replay_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let allowed_kinds = self.allowed_kinds & live.allowed_kinds;
        if allowed_kinds == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_kinds,
            max_destroy: self.max_destroy.min(live.max_destroy),
            allow_admin_purge: self.allow_admin_purge && live.allow_admin_purge,
            replay_secs: self.replay_secs.max(live.replay_secs),
            ..self
        })
    }
}

/// Effective retention, including inherited locks. Until is an exclusive
/// Unix-second deadline. Locked requires an explicit release.
#[derive(Clone, Copy)]
pub enum Retention {
    Clear,
    Locked,
    Until(i64),
}

/// Authoritative item facts for the target account. Item protections deny
/// the whole batch but do not freeze unrelated messages in the account.
#[derive(Clone, Copy)]
pub struct Message {
    pub binding: Binding,
    pub id: MessageId,
    pub is_draft: bool,
    pub legal_hold: bool,
    pub immutable: bool,
    pub retention: Retention,
}

/// Deliver binding-wide terminal evidence even on partial reads. Supply
/// exactly one current row per requested ID. Use None for incomplete or
/// ambiguous inventory, including unknown protection or mutation rights.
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
    pub messages: Option<&'a [Message]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Original decimal IDs before coercion or deduplication.
    pub destroy: &'a [&'a str],
    /// Server-derived operation key, stable across retries of this batch.
    pub destroy_sha256: Digest,
}

/// Internal classifications only. Expose a uniform refusal to callers.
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
    InvalidMessage,
    TooManyChanges,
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
    admitted_at: i64,
}

pub struct EmailDestroyHoldGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<Replay>,
}

impl EmailDestroyHoldGuard {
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

    /// Supply fresh principals from the same admission. Admin purges also
    /// require mailbox mutation rights and cannot bypass preservation.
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
        let access = access.into();
        access.authorize(self.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_TIME).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Preserve valid tightening even if the batch fails. Recompute ages
        // so a longer replay window also covers outstanding keys.
        self.held_floor = policy;
        self.last_now = now;
        self.replays.retain(|entry| {
            now.checked_sub(entry.admitted_at)
                .is_none_or(|age| age < policy.replay_secs)
        });

        if access.admin.is_some() && !policy.allow_admin_purge {
            return Err(Denial::Forbidden);
        }
        let key = Pin::new(request.destroy_sha256.0.into());
        if key == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidKey);
        }
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        validate_batch(policy, request, live.messages, now)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push(Replay {
            key,
            admitted_at: now,
        });
        Ok(())
    }
}

fn validate_batch(
    policy: Policy,
    request: Request<'_>,
    messages: Option<&[Message]>,
    now: i64,
) -> Result<(), Denial> {
    use Denial::*;
    let count = request.destroy.len();
    if count > policy.max_destroy {
        return Err(TooManyChanges);
    }
    let rows = messages.ok_or(InvalidMessage)?;
    if count == 0 || rows.len() != count {
        return Err(InvalidMessage);
    }

    // Prove exact coverage before returning any item-specific protection.
    let mut targets = HashSet::new();
    targets.try_reserve(count).map_err(|_| Capacity)?;
    for row in rows {
        if row.binding != request.binding {
            return Err(BindingMismatch);
        }
        if !targets.insert(row.id.get()) {
            return Err(InvalidMessage);
        }
    }
    for &raw in request.destroy {
        if !(1..=19).contains(&raw.len())
            || raw.starts_with('0')
            || !raw.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(InvalidMessage);
        }
        let id = raw.parse::<i64>().map_err(|_| InvalidMessage)?;
        if !targets.remove(&id) {
            return Err(InvalidMessage);
        }
    }

    if rows.iter().any(|row| row.legal_hold) {
        return Err(LegalHold);
    }
    if rows.iter().any(|row| row.immutable) {
        return Err(Immutable);
    }
    for row in rows {
        match row.retention {
            Retention::Clear => {}
            Retention::Locked => return Err(Locked),
            Retention::Until(end) if !(0..=MAX_TIME).contains(&end) => return Err(InvalidMessage),
            Retention::Until(end) if now < end => return Err(Locked),
            Retention::Until(_) => {}
        }
    }
    for row in rows {
        let kind = if row.is_draft { DRAFT } else { NON_DRAFT };
        if policy.allowed_kinds & kind == 0 {
            return Err(Forbidden);
        }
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
            allowed_kinds: ALL_KINDS,
            max_destroy: MAX_OBJECTS,
            allow_admin_purge: true,
            replay_secs: 10,
        }
    }

    fn guard() -> EmailDestroyHoldGuard {
        EmailDestroyHoldGuard::new(binding(), policy()).unwrap()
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

    fn message(id: i64) -> Message {
        Message {
            binding: binding(),
            id: MessageId::new(id).unwrap(),
            is_draft: false,
            legal_hold: false,
            immutable: false,
            retention: Retention::Clear,
        }
    }

    fn live(rows: &[Message]) -> Live<'_> {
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
            messages: Some(rows),
        }
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            destroy: &["1"],
            destroy_sha256: Digest([key; 32]),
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
                EmailDestroyHoldGuard::new(bad, policy()).err(),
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
            messages: None,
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
            g.check(owner(), live(&[message(1)]), request(1), 0),
            Err(LegalHold)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn direct_access_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let bad = Live {
            policy: None,
            messages: None,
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
        assert_eq!(g.check(owner(), live(&[message(1)]), request(1), 0), Ok(()));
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
        let held = Message {
            legal_hold: true,
            ..message(1)
        };
        assert_eq!(
            guard().check(delegate, live(&[held]), request(1), 0),
            Err(LegalHold)
        );
        let rows = [message(1)];
        let no_purge = Live {
            policy: Some(Policy {
                allow_admin_purge: false,
                ..policy()
            }),
            ..live(&rows)
        };
        let mut g = guard();
        assert_eq!(g.check(delegate, no_purge, request(1), 0), Err(Forbidden));
        assert_eq!(
            g.check(delegate, live(&rows), request(1), 0),
            Err(Forbidden)
        );
        assert_eq!(g.check(owner(), live(&rows), request(1), 0), Ok(()));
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
    fn stale_policy_cannot_relax_any_floor_even_after_denial() {
        let mut g = guard();
        let rows = [message(1), message(2)];
        let single = live(&rows[..1]);
        let batch = Request {
            destroy: &["1", "2"],
            ..request(2)
        };
        assert_eq!(g.check(owner(), single, request(1), 0), Ok(()));
        let tight = Policy {
            max_destroy: 1,
            allowed_kinds: NON_DRAFT,
            allow_admin_purge: false,
            replay_secs: 30,
            ..policy()
        };
        let refresh = Live {
            policy: Some(tight),
            ..live(&rows)
        };
        assert_eq!(g.check(owner(), refresh, batch, 5), Err(TooManyChanges));
        assert_eq!(
            g.check(owner(), live(&rows), batch, 10),
            Err(TooManyChanges)
        );
        let draft = Message {
            is_draft: true,
            ..message(1)
        };
        assert_eq!(
            g.check(owner(), live(&[draft]), request(2), 11),
            Err(Forbidden)
        );
        assert_eq!(g.check(owner(), single, request(1), 29), Err(Replay));
        assert_eq!(g.check(owner(), single, request(1), 30), Ok(()));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn disjoint_refresh_leaves_clock_policy_and_keys_intact() {
        let mut g = guard();
        let rows = [message(1)];
        let first = Policy {
            allowed_kinds: NON_DRAFT,
            ..policy()
        };
        let snapshot = Live {
            policy: Some(first),
            ..live(&rows)
        };
        assert_eq!(g.check(owner(), snapshot, request(1), 1), Ok(()));
        let disjoint = Policy {
            allowed_kinds: DRAFT,
            max_destroy: 1,
            allow_admin_purge: false,
            replay_secs: 20,
            ..policy()
        };
        assert_eq!(disjoint.validate(7), Ok(()));
        let refresh = Live {
            policy: Some(disjoint),
            ..snapshot
        };
        assert_eq!(
            g.check(owner(), refresh, request(2), 100),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == first);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.replays.len(), 1);
        assert_eq!(g.check(owner(), snapshot, request(1), 2), Err(Replay));
        assert_eq!(g.check(owner(), snapshot, request(2), 2), Ok(()));
    }

    #[test]
    fn invalid_clock_or_policy_cannot_poison_state() {
        let mut g = guard();
        let rows = [message(1)];
        let facts = live(&rows);
        assert_eq!(g.check(owner(), facts, request(1), 5), Ok(()));
        let tight = Policy {
            max_destroy: 1,
            ..policy()
        };
        for invalid in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..tight
            }),
            Some(Policy {
                allowed_kinds: 0,
                ..tight
            }),
            Some(Policy {
                allowed_kinds: 0xff,
                ..tight
            }),
            Some(Policy {
                max_destroy: 0,
                ..tight
            }),
            Some(Policy {
                max_destroy: MAX_OBJECTS + 1,
                ..tight
            }),
            Some(Policy {
                replay_secs: 0,
                ..tight
            }),
            Some(Policy {
                replay_secs: MAX_REPLAY_SECS + 1,
                ..tight
            }),
        ] {
            let refresh = Live {
                policy: invalid,
                ..facts
            };
            assert_eq!(
                g.check(owner(), refresh, request(2), 100),
                Err(InvalidPolicy)
            );
            if let Some(p) = invalid {
                assert_eq!(
                    EmailDestroyHoldGuard::new(binding(), p).err(),
                    Some(InvalidPolicy)
                );
            }
        }
        let refresh = Live {
            policy: Some(tight),
            ..facts
        };
        for now in [i64::MIN, -1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(owner(), refresh, request(2), now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == policy());
        assert_eq!(g.last_now, 5);
        assert_eq!(g.replays.len(), 1);
        assert_eq!(g.check(owner(), facts, request(1), 6), Err(Replay));
        assert_eq!(g.check(owner(), facts, request(2), 6), Ok(()));
    }

    #[test]
    fn one_protected_item_blocks_the_batch_without_spending_the_key() {
        let mut g = guard();
        let batch = Request {
            destroy: &["1", "2"],
            ..request(1)
        };
        let locked = Message {
            retention: Retention::Locked,
            ..message(1)
        };
        let immutable = Message {
            immutable: true,
            ..message(2)
        };
        let held = Message {
            legal_hold: true,
            ..message(1)
        };
        let timed = |end| Message {
            retention: Retention::Until(end),
            ..message(2)
        };
        for (rows, denial) in [
            ([immutable, held], LegalHold),
            ([locked, immutable], Immutable),
            ([message(2), locked], Locked),
            ([message(1), timed(11)], Locked),
            ([message(1), timed(-1)], InvalidMessage),
            ([message(1), timed(i64::MAX)], InvalidMessage),
        ] {
            assert_eq!(g.check(owner(), live(&rows), batch, 10), Err(denial));
        }
        assert!(g.replays.is_empty());
        assert_eq!(
            g.check(
                owner(),
                live(&[message(3)]),
                Request {
                    destroy: &["3"],
                    ..request(2)
                },
                10
            ),
            Ok(())
        );
        let rows = [timed(11), message(1)];
        assert_eq!(g.check(owner(), live(&rows), batch, 11), Ok(()));
        assert_eq!(
            g.check(owner(), live(&[message(1)]), request(1), 11),
            Err(Replay)
        );
    }

    #[test]
    fn exact_inventory_required_before_disclosing_item_protection() {
        let mut g = guard();
        let batch = Request {
            destroy: &["1", "2"],
            ..request(1)
        };
        let held = Message {
            legal_hold: true,
            ..message(1)
        };
        let foreign = Message {
            binding: Binding {
                generation: Generation(11),
                ..binding()
            },
            ..held
        };
        assert_eq!(
            g.check(owner(), live(&[foreign, message(2)]), batch, 0),
            Err(BindingMismatch)
        );
        for facts in [
            Live {
                messages: None,
                ..live(&[])
            },
            live(&[held]),
            live(&[held, held]),
            live(&[held, message(3)]),
            live(&[held, message(2), message(3)]),
        ] {
            assert_eq!(g.check(owner(), facts, batch, 0), Err(InvalidMessage));
        }
        let duplicate = Request {
            destroy: &["1", "1"],
            ..batch
        };
        assert_eq!(
            g.check(owner(), live(&[held, message(2)]), duplicate, 0),
            Err(InvalidMessage)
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
            Err(InvalidMessage)
        );
        assert!(g.replays.is_empty());
    }

    #[test]
    fn canonical_decimal_ids_only() {
        let mut g = guard();
        let rows = [message(1)];
        for raw in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "-0.0",
            "1.0",
            "1e0",
            "9223372036854775808",
            "10000000000000000000",
            " 1",
            "1\n",
            "1\u{c}",
            "\u{a0}1",
            "1\u{3000}",
            "\u{115f}1",
            "1\u{1160}",
            "1\u{3164}",
            "1\u{ffa0}",
            "1\u{fe00}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{e01ef}",
        ] {
            let bad = Request {
                destroy: &[raw],
                ..request(1)
            };
            assert_eq!(g.check(owner(), live(&rows), bad, 0), Err(InvalidMessage));
        }
        let max = Request {
            destroy: &["9223372036854775807"],
            ..request(1)
        };
        assert_eq!(g.check(owner(), live(&[message(i64::MAX)]), max, 0), Ok(()));
    }

    #[test]
    fn count_is_bounded_before_deduplication_or_inventory_lookup() {
        let mut g = guard();
        let over = Request {
            destroy: &["1"; MAX_OBJECTS + 1],
            ..request(1)
        };
        assert_eq!(g.check(owner(), live(&[]), over, 0), Err(TooManyChanges));
        let rows: Vec<_> = (1..=MAX_OBJECTS).map(|i| message(i as i64)).collect();
        let strings: Vec<_> = rows.iter().map(|m| m.id.decimal()).collect();
        let ids: Vec<_> = strings.iter().rev().map(String::as_str).collect();
        let full = Request {
            destroy: &ids,
            ..request(1)
        };
        assert_eq!(g.check(owner(), live(&rows), full, 0), Ok(()));
    }

    #[test]
    fn replay_keys_expire_independently_and_reclaim_capacity() {
        let mut g = guard();
        let rows = [message(1)];
        let facts = live(&rows);
        assert_eq!(g.check(owner(), facts, request(0), 0), Err(InvalidKey));
        assert_eq!(g.check(owner(), facts, request(1), 0), Ok(()));
        for i in 1..MAX_REPLAYS {
            let mut bytes = [0; 32];
            bytes[..size_of::<usize>()].copy_from_slice(&i.to_be_bytes());
            let r = Request {
                destroy_sha256: Digest(bytes),
                ..request(1)
            };
            assert_eq!(g.check(owner(), facts, r, 1), Ok(()));
        }
        assert_eq!(g.check(owner(), facts, request(1), 9), Err(Replay));
        assert_eq!(g.check(owner(), facts, request(2), 9), Err(Capacity));
        assert_eq!(g.check(owner(), facts, request(2), 10), Ok(()));
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(g.check(owner(), facts, request(2), 11), Err(Replay));
        assert_eq!(g.replays.len(), 1);
        assert_eq!(g.check(owner(), facts, request(1), 11), Ok(()));
    }
}

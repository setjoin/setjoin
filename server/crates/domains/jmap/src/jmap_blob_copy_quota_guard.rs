//! RFC 8620 §6.3 preflight for one destination binding across all sources.
//! Serialize with the quota writer. Recheck ownership, policy and measured
//! content at commit. Local reservations survive failed/unknown commits and
//! replay expiry. Reconcile usage, fences, floors and keys from authoritative
//! state before replacing a guard. No storage or protocol effects here.
#![forbid(unsafe_code)]

pub use crate::blob_copy_quota_guard::{Totals, MAX_BATCH_BYTES, MAX_BLOBS, MAX_BLOB_BYTES};
pub use crate::jmap_blob_copy_cap_guard::Account;
use crate::mailbox_import_quota_guard::MAX_MAILBOXES_PER_TENANT;
use crate::submission_rate_guard::{MAX_EVENTS, MAX_WINDOW_SECS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Per-call limits, cumulative destination quota and strictly increasing
/// source mailbox IDs. A longer retry window protects new and retained keys.
pub struct Policy {
    pub tenant_id: i64,
    pub max_blobs: usize,
    pub max_bytes: u64,
    pub quota: Totals,
    pub replay_secs: i64,
    pub allowed_sources: Vec<MailboxId>,
}

impl Policy {
    fn validate(&self, binding: Binding) -> Result<(), Denial> {
        let valid_quota = 1..=i64::MAX as u64;
        if self.tenant_id != binding.tenant_id
            || !(1..=MAX_BLOBS).contains(&self.max_blobs)
            || !(1..=MAX_BATCH_BYTES).contains(&self.max_bytes)
            || !valid_quota.contains(&self.quota.blobs)
            || !valid_quota.contains(&self.quota.bytes)
            || !(1..=MAX_WINDOW_SECS).contains(&self.replay_secs)
            || !(1..=MAX_MAILBOXES_PER_TENANT).contains(&self.allowed_sources.len())
            || !self.allowed_sources.is_sorted_by(|a, b| a < b)
            || self.allowed_sources.contains(&binding.account_id)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: &Self, binding: Binding) -> Result<(), Denial> {
        live.validate(binding)?;
        let allowed = |id: &MailboxId| live.allowed_sources.binary_search(id).is_ok();
        if !self.allowed_sources.iter().any(allowed) {
            return Err(Denial::InvalidPolicy);
        }
        self.allowed_sources.retain(allowed);
        self.max_blobs = self.max_blobs.min(live.max_blobs);
        self.max_bytes = self.max_bytes.min(live.max_bytes);
        self.quota.blobs = self.quota.blobs.min(live.quota.blobs);
        self.quota.bytes = self.quota.bytes.min(live.quota.bytes);
        self.replay_secs = self.replay_secs.max(live.replay_secs);
        Ok(())
    }
}

/// Trusted destination evidence. Report terminal events even without grants,
/// policy or a usable clock. Usage includes other writers' reservations and
/// excludes this guard's outstanding charges.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<&'a Policy>,
    pub used: Totals,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// Destination, including the decoded toAccountId.
    pub binding: Binding,
    pub from_account_id: MailboxId,
    /// Server-derived operation digest stable across retries.
    pub operation: Digest,
    /// Original order and multiplicity, before any deduplication.
    pub blob_ids: &'a [&'a str],
}

/// Verified source metadata for an owned, readable, unprotected blob.
pub struct Blob {
    pub binding: Binding,
    pub sha256: Digest,
    pub bytes: u64,
}

/// Internal categories only. No selectors, hashes, positions or partial usage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidBatch,
    TooLarge,
    OverQuota,
    Overflow,
    Capacity,
    InvalidKey,
    Replay,
}

// Exact system column of roles::PERM_CLASSES, including shared reads.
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

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<&'a AdminPrincipal> for Admin<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            actor: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

/// Supply fresh sealed principals from one admission. A privileged pipeline
/// call must also supply its admin principal. It cannot replace either owner.
pub struct Proof<'a> {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    direct: bool,
    source: Option<Binding>,
    destination: Option<Binding>,
    admin: Option<Admin<'a>>,
}

fn owner(account: Account<'_>) -> Option<Binding> {
    let mailbox = account.principal;
    if mailbox.mailbox() != account.account_id
        || !mailbox.authority().is_owner()
        || mailbox.agent_grant_id().is_some()
        || mailbox.impersonator().is_some()
    {
        return None;
    }
    Some(Binding {
        tenant_id: account.tenant_id,
        account_id: mailbox.mailbox(),
        user_id: mailbox.actor(),
        generation: mailbox.generation(),
    })
}

impl<'a> Proof<'a> {
    pub fn new(
        user: &UserPrincipal,
        source: Option<Account<'_>>,
        destination: Option<Account<'_>>,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            direct: !user.is_guest()
                && user.agent_grant_id().is_none()
                && user.impersonator().is_none(),
            source: source.and_then(owner),
            destination: destination.and_then(owner),
            admin: admin.map(Admin::from),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.destination != Some(binding)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, from: MailboxId) -> Result<Binding, Denial> {
        self.require_direct_user(binding)?;
        let source = Binding {
            account_id: from,
            ..binding
        };
        if from == binding.account_id || self.source != Some(source) {
            return Err(Denial::Forbidden);
        }
        if let Some(admin) = self.admin {
            let classes = admin.classes.ok_or(Denial::Forbidden)?;
            if admin.actor != self.user
                || admin.admin_scope != Some(binding.tenant_id)
                || admin.roles != 1
                || !admin.unconfined
                || admin.global
                || classes.len() != 1
                || !classes.contains("system")
                || admin.permissions.len() > SYSTEM_PERMISSIONS.len()
                || admin.permissions.contains("users.impersonate")
                || !admin.permissions.contains("mail.pipeline")
                || admin
                    .permissions
                    .iter()
                    .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(source)
    }
}

type Pin = CtOutput<Sha256>;

fn pin(digest: Digest) -> Pin {
    Pin::new(digest.0.into())
}

fn parse_ids(raw: &[&str], max_blobs: usize) -> Result<Vec<Digest>, Denial> {
    if !(1..=max_blobs).contains(&raw.len()) {
        return Err(Denial::InvalidBatch);
    }
    let mut ids = Vec::new();
    ids.try_reserve(raw.len()).map_err(|_| Denial::Capacity)?;
    for value in raw {
        let id = Digest::from_hex(value).map_err(|_| Denial::InvalidBatch)?;
        let digest = pin(id);
        if digest == pin(Digest([0; 32])) || ids.iter().any(|&other| pin(other) == digest) {
            return Err(Denial::InvalidBatch);
        }
        ids.push(id);
    }
    Ok(ids)
}

fn add(a: Totals, b: Totals) -> Result<Totals, Denial> {
    Ok(Totals {
        blobs: a.blobs.checked_add(b.blobs).ok_or(Denial::Overflow)?,
        bytes: a.bytes.checked_add(b.bytes).ok_or(Denial::Overflow)?,
    })
}

struct Replay {
    key: Pin,
    accepted_at: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    reserved: Totals,
    replays: Vec<Replay>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        ceiling.validate(binding)?;
        // The guard takes ownership of this allocation for its lifetime.
        if ceiling.allowed_sources.capacity() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: ceiling,
            last_now: 0,
            reserved: Totals::default(),
            replays: Vec::new(),
        })
    }

    /// Clockless, allocation-free intake. A stronger event upgrades a previous
    /// denial. Success conveys no permission and does not reveal quarantine.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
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

    /// Resolve only within the supplied source binding. Return None for
    /// missing, ambiguous, protected or unauthorized rows. No writes during
    /// lookup. Only complete success spends quota and records the retry key.
    pub fn reserve(
        &mut self,
        proof: Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        mut resolve: impl FnMut(Binding, Digest) -> Option<Blob>,
    ) -> Result<Totals, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        let source = proof.authorize(self.binding, request.from_account_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // A valid tightening survives even a denied batch. No state changes
        // on an invalid clock, malformed policy or empty intersection.
        self.held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?, self.binding)?;
        self.last_now = now;
        let policy = &self.held_floor;
        self.replays.retain(|entry| {
            now.checked_sub(entry.accepted_at)
                .is_none_or(|age| age < policy.replay_secs)
        });
        if !policy.allowed_sources.contains(&source.account_id) {
            return Err(Denial::Forbidden);
        }
        let key = pin(request.operation);
        if key == pin(Digest([0; 32])) {
            return Err(Denial::InvalidKey);
        }
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }

        // Validate the entire bounded list before any metadata lookup.
        let ids = parse_ids(request.blob_ids, policy.max_blobs)?;
        let mut charge = Totals {
            blobs: u64::try_from(ids.len()).map_err(|_| Denial::Overflow)?,
            bytes: 0,
        };
        let current = add(live.used, self.reserved)?;
        let initial = add(current, charge)?;
        if initial.blobs > policy.quota.blobs || initial.bytes > policy.quota.bytes {
            return Err(Denial::OverQuota);
        }
        let empty = Pin::new(Sha256::digest([]));
        for id in ids {
            let blob = resolve(source, id).ok_or(Denial::Forbidden)?;
            if blob.binding != source
                || pin(blob.sha256) != pin(id)
                || (blob.bytes == 0) != (pin(id) == empty)
            {
                return Err(Denial::Forbidden);
            }
            charge.bytes = charge
                .bytes
                .checked_add(blob.bytes)
                .ok_or(Denial::Overflow)?;
            if blob.bytes > MAX_BLOB_BYTES || charge.bytes > policy.max_bytes {
                return Err(Denial::TooLarge);
            }
        }
        if add(current, charge)?.bytes > policy.quota.bytes {
            return Err(Denial::OverQuota);
        }
        let reserved = add(self.reserved, charge)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push(Replay {
            key,
            accepted_at: now,
        });
        self.reserved = reserved;
        Ok(charge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "abababababababababababababababababababababababababababababababab";
    const B: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const BATCH: Totals = Totals {
        blobs: 2,
        bytes: 10,
    };

    fn mailbox(id: i64) -> MailboxId {
        MailboxId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: mailbox(11),
            user_id: ActorId::new(13).unwrap(),
            generation: Generation(2),
        }
    }

    fn source() -> Binding {
        Binding {
            account_id: mailbox(17),
            ..binding()
        }
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 7,
            max_blobs: 2,
            max_bytes: 10,
            quota: Totals {
                blobs: 8,
                bytes: 40,
            },
            replay_secs: 10,
            allowed_sources: vec![mailbox(17), mailbox(19)],
        }
    }

    fn live(policy: &Policy) -> Live<'_> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(policy),
            used: Totals::default(),
        }
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            from_account_id: source().account_id,
            operation: Digest([key; 32]),
            blob_ids: &[A, B],
        }
    }

    fn proof() -> Proof<'static> {
        Proof {
            domain_id: Some(7),
            user: (binding().user_id, binding().generation),
            direct: true,
            source: Some(source()),
            destination: Some(binding()),
            admin: None,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), policy()).unwrap()
    }

    fn no_lookup(_: Binding, _: Digest) -> Option<Blob> {
        panic!("unexpected metadata lookup")
    }

    fn found(binding: Binding, sha256: Digest) -> Option<Blob> {
        assert!(binding == source());
        Some(Blob {
            binding,
            sha256,
            bytes: 5,
        })
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_install_a_fence() {
        let p = policy();
        let held = Live {
            legal_hold: true,
            ..live(&p)
        };
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                Guard::new(invalid, policy()),
                Err(Denial::Forbidden)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            source(),
            Binding {
                user_id: ActorId::new(14).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(3),
                ..binding()
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..request(1)
            };
            let wrong = Live {
                binding: foreign,
                ..held
            };
            assert_eq!(g.observe(wrong), Err(Denial::Forbidden));
            assert_eq!(
                g.reserve(proof(), held, other, 0, no_lookup),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(live(&p)), Ok(()));
            assert_eq!(g.observe(held), Err(Denial::LegalHold));
            assert_eq!(
                g.reserve(proof(), live(&p), other, 0, no_lookup),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.reserve(proof(), wrong, request(1), 0, no_lookup),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(wrong), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_clock_policy_or_grants() {
        let mut g = guard();
        let p = policy();
        let mut event = Live {
            policy: None,
            disabled: true,
            ..live(&p)
        };
        let missing = Proof {
            source: None,
            ..proof()
        };
        assert_eq!(
            g.reserve(missing, event, request(1), -1, no_lookup),
            Err(Denial::Disabled)
        );
        event.revoked = true;
        assert_eq!(g.observe(event), Err(Denial::Revoked));
        event.compromised = true;
        assert_eq!(g.observe(event), Err(Denial::Compromised));
        event.locked = true;
        assert_eq!(g.observe(event), Err(Denial::Locked));
        event.immutable = true;
        assert_eq!(g.observe(event), Err(Denial::Immutable));
        event.legal_hold = true;
        assert_eq!(g.observe(event), Err(Denial::LegalHold));
        assert_eq!(g.observe(live(&p)), Err(Denial::LegalHold));
        assert_eq!(guard().observe(event), Err(Denial::LegalHold));
    }

    #[test]
    fn both_direct_owners_must_match_before_transient_or_input_errors() {
        let p = policy();
        let mut g = guard();
        let bad = Live {
            policy: None,
            quarantined: true,
            ..live(&p)
        };
        assert_eq!(g.observe(bad), Ok(()));
        for denied in [
            Proof {
                direct: false,
                ..proof()
            },
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(8),
                ..proof()
            },
            Proof {
                user: (binding().user_id, Generation(0)),
                ..proof()
            },
            Proof {
                source: None,
                ..proof()
            },
            Proof {
                destination: None,
                ..proof()
            },
            Proof {
                destination: Some(source()),
                ..proof()
            },
            Proof {
                source: Some(Binding {
                    tenant_id: 8,
                    ..source()
                }),
                ..proof()
            },
            Proof {
                source: Some(Binding {
                    user_id: ActorId::new(23).unwrap(),
                    ..source()
                }),
                ..proof()
            },
            Proof {
                source: Some(Binding {
                    generation: Generation(1),
                    ..source()
                }),
                ..proof()
            },
        ] {
            assert_eq!(
                g.reserve(denied, bad, request(0), -1, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        let same = Request {
            from_account_id: binding().account_id,
            ..request(1)
        };
        assert_eq!(
            g.reserve(proof(), bad, same, 0, no_lookup),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.reserve(proof(), bad, request(0), -1, no_lookup),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 0, found),
            Ok(BATCH)
        );
    }

    #[test]
    fn system_permissions_match_the_sod_catalog() {
        let table = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn pipeline_cannot_splice_roles_scope_or_sod_classes() {
        let p = policy();
        let system = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "audit".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let admin = || Admin {
            actor: proof().user,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&system),
            permissions: &permissions,
        };
        let check = |admin| {
            let privileged = Proof {
                admin: Some(admin),
                ..proof()
            };
            guard().reserve(privileged, live(&p), request(1), 0, found)
        };
        assert_eq!(check(admin()), Ok(BATCH));
        let all = SYSTEM_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            check(Admin {
                permissions: &all,
                ..admin()
            }),
            Ok(BATCH)
        );
        for denied in [
            Admin {
                actor: (binding().user_id, Generation(1)),
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                admin_scope: Some(8),
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(&mixed),
                ..admin()
            },
        ] {
            assert_eq!(check(denied), Err(Denial::Forbidden));
        }
        for extra in ["users.impersonate", "mail.security", "unknown"] {
            let perms = BTreeSet::from(["mail.pipeline".to_owned(), extra.to_owned()]);
            let denied = Proof {
                admin: Some(Admin {
                    permissions: &perms,
                    ..admin()
                }),
                ..proof()
            };
            assert_eq!(
                guard().reserve(denied, live(&p), request(1), -1, no_lookup),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn stale_policy_cannot_restore_caps_quota_or_sources_after_denial() {
        let mut g = guard();
        let original = policy();
        let tight = Policy {
            max_blobs: 1,
            max_bytes: 4,
            quota: Totals { blobs: 1, bytes: 4 },
            allowed_sources: vec![mailbox(17), mailbox(23)],
            ..policy()
        };
        assert_eq!(
            g.reserve(proof(), live(&tight), request(1), 0, no_lookup),
            Err(Denial::InvalidBatch)
        );
        let stale = live(&original);
        assert_eq!(
            g.reserve(proof(), stale, request(1), 0, no_lookup),
            Err(Denial::InvalidBatch)
        );
        let one = Request {
            blob_ids: &[A],
            ..request(1)
        };
        assert_eq!(
            g.reserve(proof(), stale, one, 0, found),
            Err(Denial::TooLarge)
        );
        assert_eq!(g.held_floor.quota, tight.quota);
        assert!(g.held_floor.allowed_sources == [mailbox(17)]);
        let other = Binding {
            account_id: mailbox(19),
            ..source()
        };
        let denied = Proof {
            source: Some(other),
            ..proof()
        };
        let req = Request {
            from_account_id: other.account_id,
            ..one
        };
        assert_eq!(
            g.reserve(denied, stale, req, 0, no_lookup),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.reserved, Totals::default());
        assert!(g.replays.is_empty());
    }

    #[test]
    fn intersection_uses_the_tightened_sources_and_never_partially_applies() {
        let mut g = guard();
        let first = Policy {
            allowed_sources: vec![mailbox(17)],
            ..policy()
        };
        let second = Policy {
            allowed_sources: vec![mailbox(19)],
            max_blobs: 1,
            replay_secs: 20,
            ..policy()
        };
        assert_eq!(
            g.reserve(proof(), live(&first), request(1), 0, found),
            Ok(BATCH)
        );
        assert_eq!(
            g.reserve(proof(), live(&second), request(2), 15, no_lookup),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 0);
        assert_eq!(g.replays.len(), 1);
        assert_eq!(
            g.reserve(proof(), live(&first), request(1), 10, found),
            Ok(BATCH)
        );
    }

    #[test]
    fn disjoint_refresh_invalid_policy_and_bad_clocks_preserve_all_state() {
        let mut g = guard();
        let p = policy();
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 2, found),
            Ok(BATCH)
        );
        let disjoint = Policy {
            allowed_sources: vec![mailbox(23)],
            max_bytes: 1,
            ..policy()
        };
        assert!(disjoint.validate(binding()).is_ok());
        for invalid in [
            disjoint,
            Policy {
                tenant_id: 8,
                ..policy()
            },
            Policy {
                max_blobs: 0,
                ..policy()
            },
            Policy {
                max_blobs: MAX_BLOBS + 1,
                ..policy()
            },
            Policy {
                max_bytes: 0,
                ..policy()
            },
            Policy {
                max_bytes: MAX_BATCH_BYTES + 1,
                ..policy()
            },
            Policy {
                quota: Totals::default(),
                ..policy()
            },
            Policy {
                replay_secs: 0,
                ..policy()
            },
            Policy {
                allowed_sources: vec![],
                ..policy()
            },
            Policy {
                allowed_sources: vec![mailbox(17); 2],
                ..policy()
            },
            Policy {
                allowed_sources: vec![mailbox(11)],
                ..policy()
            },
        ] {
            assert_eq!(
                g.reserve(proof(), live(&invalid), request(2), 20, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Policy {
            max_bytes: 1,
            ..policy()
        };
        for time in [-1, 1, i64::MAX] {
            assert_eq!(
                g.reserve(proof(), live(&tight), request(2), time, no_lookup),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.reserved, BATCH);
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 2, no_lookup),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(2), 2, found),
            Ok(BATCH)
        );
    }

    #[test]
    fn reject_duplicates_zero_and_noncanonical_ids_before_any_lookup() {
        let p = policy();
        let mut g = guard();
        for bad in [
            "",
            A,
            &"0".repeat(64),
            &A.to_uppercase(),
            "-0.0",
            "\u{c}",
            "\u{a0}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let req = Request {
                blob_ids: &[A, bad],
                ..request(1)
            };
            assert_eq!(
                g.reserve(proof(), live(&p), req, 0, no_lookup),
                Err(Denial::InvalidBatch)
            );
        }
        let empty = Request {
            blob_ids: &[],
            ..request(1)
        };
        assert_eq!(
            g.reserve(proof(), live(&p), empty, 0, no_lookup),
            Err(Denial::InvalidBatch)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(0), 0, no_lookup),
            Err(Denial::InvalidKey)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 0, found),
            Ok(BATCH)
        );
    }

    #[test]
    fn failed_inventory_never_charges_a_prefix_or_consumes_the_key() {
        let mut g = guard();
        let p = policy();
        for invalid in [
            None,
            Some(Blob {
                binding: binding(),
                sha256: Digest([0xcd; 32]),
                bytes: 5,
            }),
            Some(Blob {
                binding: source(),
                sha256: Digest([0; 32]),
                bytes: 5,
            }),
            Some(Blob {
                binding: source(),
                sha256: Digest([0xab; 32]),
                bytes: 5,
            }),
            Some(Blob {
                binding: source(),
                sha256: Digest([0xcd; 32]),
                bytes: 0,
            }),
        ] {
            let mut second = invalid;
            let result = g.reserve(proof(), live(&p), request(1), 0, |b, id| {
                if pin(id) == pin(Digest([0xab; 32])) {
                    found(b, id)
                } else {
                    second.take()
                }
            });
            assert_eq!(result, Err(Denial::Forbidden));
            assert_eq!(g.reserved, Totals::default());
            assert!(g.replays.is_empty());
        }
        let oversized = |binding, sha256| {
            Some(Blob {
                binding,
                sha256,
                bytes: MAX_BLOB_BYTES + 1,
            })
        };
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 0, oversized),
            Err(Denial::TooLarge)
        );
        let empty = Request {
            blob_ids: &[EMPTY],
            ..request(1)
        };
        assert_eq!(
            g.reserve(proof(), live(&p), empty, 0, found),
            Err(Denial::Forbidden)
        );
        let zero = |binding, sha256| {
            Some(Blob {
                binding,
                sha256,
                bytes: 0,
            })
        };
        assert_eq!(
            g.reserve(proof(), live(&p), empty, 0, zero),
            Ok(Totals { blobs: 1, bytes: 0 })
        );
    }

    #[test]
    fn exact_quota_includes_usage_and_outstanding_reservations() {
        let mut g = guard();
        let p = policy();
        let used = |blobs, bytes| Live {
            used: Totals { blobs, bytes },
            ..live(&p)
        };
        assert_eq!(
            g.reserve(proof(), used(u64::MAX, 0), request(1), 0, no_lookup),
            Err(Denial::Overflow)
        );
        assert_eq!(
            g.reserve(proof(), used(7, 0), request(1), 0, no_lookup),
            Err(Denial::OverQuota)
        );
        assert_eq!(
            g.reserve(proof(), used(0, 31), request(1), 0, found),
            Err(Denial::OverQuota)
        );
        assert_eq!(
            g.reserve(proof(), used(6, 30), request(1), 0, found),
            Ok(BATCH)
        );
        assert_eq!(
            g.reserve(proof(), used(0, u64::MAX), request(2), 0, no_lookup),
            Err(Denial::Overflow)
        );
        assert_eq!(
            g.reserve(proof(), used(6, 30), request(2), 0, no_lookup),
            Err(Denial::OverQuota)
        );
        assert_eq!(g.reserved, BATCH);
    }

    #[test]
    fn a_longer_window_protects_existing_keys_even_after_a_stale_refresh() {
        let mut g = guard();
        let p = policy();
        let extended = Policy {
            replay_secs: 20,
            ..policy()
        };
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 0, found),
            Ok(BATCH)
        );
        assert_eq!(
            g.reserve(proof(), live(&extended), request(1), 5, no_lookup),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 19, no_lookup),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.reserve(proof(), live(&p), request(1), 20, found),
            Ok(BATCH)
        );
    }

    #[test]
    fn retries_are_isolated_and_expire_without_refunding_quota() {
        let mut g = guard();
        let p = policy();
        let l = live(&p);
        assert_eq!(g.reserve(proof(), l, request(1), 0, found), Ok(BATCH));
        assert_eq!(g.reserve(proof(), l, request(2), 1, found), Ok(BATCH));
        assert_eq!(
            g.reserve(proof(), l, request(1), 9, no_lookup),
            Err(Denial::Replay)
        );
        assert_eq!(g.reserve(proof(), l, request(1), 10, found), Ok(BATCH));
        assert_eq!(
            g.reserve(proof(), l, request(2), 10, no_lookup),
            Err(Denial::Replay)
        );
        assert_eq!(g.replays.len(), 2);
        assert_eq!(
            g.reserved,
            Totals {
                blobs: 6,
                bytes: 30
            }
        );
    }
}

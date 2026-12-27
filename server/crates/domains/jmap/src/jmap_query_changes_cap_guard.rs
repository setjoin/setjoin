//! Direct-owner Email/queryChanges (RFC 8620 and RFC 8621).
//! Keep one guard per binding and issued query cursor. Seed pins and expiry
//! from a trusted Email/query snapshot, never from the caller. Use unique
//! state tokens and do not reissue expired tokens. Restore from
//! authority or force a fresh query after state loss. Deliver binding-wide
//! terminal observations to every cursor, including idle ones.
//!
//! Prepare before the scoped read. Serialize acceptance and publication with
//! revocation. Withhold the entire delta on error, including a truncated read.
//! A backend reporting canCalculateChanges=false cannot supply this evidence.
#![forbid(unsafe_code)]

use setjoin_authz::{
    principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashSet};

pub const MAX_CHANGES: usize = 500;
const MAX_STATE_BYTES: usize = 256;
const MAX_RETIRED: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_UINT: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Default)]
pub struct Status {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_changes: usize,
}

/// Fresh, independent evidence from the scoped snapshot.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
    pub can_calculate_changes: bool,
}

/// Server SHA-256 pins over the exact issued state, canonical resolved
/// filter/sort/collapseThreads projection and optional upToId respectively.
/// Expiration is exclusive, in Unix seconds.
#[derive(Clone, Copy)]
pub struct Cursor {
    pub state_sha256: [u8; 32],
    pub query_sha256: [u8; 32],
    pub anchor_sha256: Option<[u8; 32]>,
    pub expires_at: i64,
}

/// Compute the digest server-side after validating the query. The anchor
/// for queryChanges is upToId, distinct from Email/query pagination.
#[derive(Clone, Copy)]
pub struct Query<'a> {
    pub query_sha256: [u8; 32],
    pub up_to_id: Option<&'a str>,
}

/// Strictly decode JSON integers without coercion, rounding or defaulting
/// invalid values. Preserve explicit zero for rejection.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub query: Query<'a>,
    pub since_query_state: &'a str,
    pub max_changes: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub binding: Binding,
    pub id: &'a str,
}

#[derive(Clone, Copy)]
pub struct Added<'a> {
    pub email: Change<'a>,
    pub index: u64,
}

/// Project the actual executed query and row bindings from the complete
/// scoped result. An unchanged state retains its original expiry.
pub struct Page<'a> {
    pub binding: Binding,
    pub query: Query<'a>,
    pub complete: bool,
    pub old_query_state: &'a str,
    pub new_query_state: &'a str,
    pub expires_at: i64,
    pub removed: &'a [Change<'a>],
    pub added: &'a [Added<'a>],
}

/// Internal categories only. Never include query text, IDs or state in errors.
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
    CannotCalculateChanges,
    InvalidMaxChanges,
    TooManyChanges,
    InvalidPage,
    Capacity,
}

// Both the admin-identity catalog and authz lookup are crate-private.
// Keep exact class memberships, including shared reads, under a parity test.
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

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Admin<'_> {
    fn check(&self, binding: Binding, signed: &[String]) -> Result<(), Denial> {
        let classes = self.classes.ok_or(Denial::Forbidden)?;
        if self.actor != (binding.user_id, binding.generation)
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || classes.len() != 1
            || self.permissions.is_empty()
            || self.permissions.len() > PERM_CLASSES.len()
            || signed.len() > self.permissions.len()
            || signed
                .iter()
                .any(|p| p.len() > 64 || !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        // Unknown permissions (including users.impersonate) have no class.
        for permission in self.permissions {
            if !PERM_CLASSES.iter().any(|(name, allowed)| {
                permission == name && allowed.iter().any(|class| classes.contains(*class))
            }) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

/// Project fresh evidence from one verified session. Administrative grants
/// never substitute for ownership. A signed admin needs live scoped RBAC.
pub struct Proof<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
    signed_admin: bool,
    signed_permissions: &'a [String],
    admin: Option<Admin<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        session: &'a AuthContext,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: session.user_id() == user.user().get()
                && session.mailbox_id() == mailbox.mailbox().get()
                && session
                    .signed_domain_scope()
                    .is_none_or(|tenant| Some(tenant) == user.domain_id())
                && !session.is_guest()
                && !session.mailbox_blocked()
                && session.actor_id().is_none()
                && mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            signed_admin: session.signed_admin(),
            signed_permissions: session.signed_permissions(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        match (self.signed_admin, &self.admin) {
            (false, None) if self.signed_permissions.is_empty() => Ok(()),
            (true, Some(admin)) => admin.check(binding, self.signed_permissions),
            _ => Err(Denial::Forbidden),
        }
    }
}

type Pin = CtOutput<Sha256>;

fn pin(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::CannotCalculateChanges);
    }
    Ok(pin)
}

fn state(token: &str) -> Result<Pin, Denial> {
    // Local opaque tokens use visible ASCII only. Never trim or normalize.
    if !(1..=MAX_STATE_BYTES).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Denial::CannotCalculateChanges);
    }
    pin(Sha256::digest(token.as_bytes()).into())
}

fn valid_id(id: &str) -> bool {
    (1..=255).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, PartialEq, Eq)]
struct Pins {
    query: Pin,
    anchor: Option<Pin>,
    state: Pin,
    expires_at: i64,
}

impl Pins {
    fn check(&self, query: Query<'_>, token: &str) -> Result<(), Denial> {
        let anchor = query
            .up_to_id
            .map(|id| {
                if !valid_id(id) {
                    return Err(Denial::CannotCalculateChanges);
                }
                pin(Sha256::digest(id.as_bytes()).into())
            })
            .transpose()?;
        if self.query != pin(query.query_sha256)?
            || self.anchor != anchor
            || self.state != state(token)?
        {
            return Err(Denial::CannotCalculateChanges);
        }
        Ok(())
    }
}

/// Single-use budget. Execute exactly the resolved query and anchor.
#[must_use]
pub struct Prepared {
    binding: Binding,
    pins: Pins,
    max_changes: usize,
}

impl Prepared {
    pub fn max_changes(&self) -> usize {
        self.max_changes
    }
}

pub struct Guard {
    binding: Binding,
    pins: Pins,
    terminal: Option<Denial>,
    held_floor: usize,
    last_now: i64,
    retired: Vec<(Pin, i64)>,
}

impl Guard {
    pub fn new(binding: Binding, cursor: Cursor) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_UNIX_SECONDS).contains(&cursor.expires_at) {
            return Err(Denial::CannotCalculateChanges);
        }
        Ok(Self {
            binding,
            pins: Pins {
                query: pin(cursor.query_sha256)?,
                anchor: cursor.anchor_sha256.map(pin).transpose()?,
                state: pin(cursor.state_sha256)?,
                expires_at: cursor.expires_at,
            },
            terminal: None,
            held_floor: MAX_CHANGES,
            last_now: 0,
            retired: Vec::new(),
        })
    }

    /// Clockless terminal observation only. A stronger fact upgrades an
    /// existing fence. Success grants no access and reveals no quarantine.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    fn authorize(
        &mut self,
        binding: Binding,
        proof: &Proof<'_>,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.binding, live.status)?;
        proof.require_direct_user(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_CHANGES).contains(&policy.max_changes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        // A valid policy tightening survives even a request it excludes.
        // Record trusted time before checking expiry so a clock rollback
        // cannot resurrect a cursor or an expired replay entry.
        self.held_floor = self.held_floor.min(policy.max_changes);
        self.last_now = now;
        self.retired.retain(|(_, expiry)| *expiry > now);
        if !live.can_calculate_changes || now >= self.pins.expires_at {
            return Err(Denial::CannotCalculateChanges);
        }
        Ok(())
    }

    pub fn prepare(
        &mut self,
        proof: &Proof<'_>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Prepared, Denial> {
        self.authorize(request.binding, proof, live, now)?;
        self.pins.check(request.query, request.since_query_state)?;
        let max_changes = match request.max_changes {
            None => self.held_floor,
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|n| (1..=self.held_floor).contains(n))
                .ok_or(Denial::InvalidMaxChanges)?,
        };
        Ok(Prepared {
            binding: self.binding,
            pins: self.pins.clone(),
            max_changes,
        })
    }

    /// Recheck authority and the exact cursor at publication. Rotate only
    /// after validating the whole result and reserving replay protection.
    pub fn accept(
        &mut self,
        proof: &Proof<'_>,
        live: Live,
        read: Prepared,
        page: &Page<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if page.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.authorize(read.binding, proof, live, now)?;
        if read.max_changes > self.held_floor {
            return Err(Denial::InvalidMaxChanges);
        }
        if read.pins != self.pins || !page.complete {
            return Err(Denial::CannotCalculateChanges);
        }
        self.pins.check(page.query, page.old_query_state)?;
        let next = state(page.new_query_state)?;
        if page.expires_at <= now || page.expires_at > MAX_UNIX_SECONDS {
            return Err(Denial::CannotCalculateChanges);
        }
        page.validate(read.max_changes)?;
        if next == self.pins.state {
            if !page.added.is_empty()
                || !page.removed.is_empty()
                || page.expires_at != self.pins.expires_at
            {
                return Err(Denial::InvalidPage);
            }
        } else {
            if self.retired.iter().any(|(pin, _)| pin == &next) {
                return Err(Denial::CannotCalculateChanges);
            }
            if self.retired.len() >= MAX_RETIRED {
                return Err(Denial::Capacity);
            }
            self.retired.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.retired
                .push((self.pins.state.clone(), self.pins.expires_at));
            self.pins.state = next;
            self.pins.expires_at = page.expires_at;
        }
        Ok(())
    }
}

impl Page<'_> {
    fn validate(&self, limit: usize) -> Result<(), Denial> {
        let count = self
            .removed
            .len()
            .checked_add(self.added.len())
            .filter(|&count| count <= limit)
            .ok_or(Denial::TooManyChanges)?;
        let mut seen = HashSet::new();
        seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
        // A move can appear once on each side. Charge both operations.
        for row in self.removed {
            validate_change(self.binding, *row, &mut seen)?;
        }
        seen.clear();
        let mut previous = None;
        for added in self.added {
            validate_change(self.binding, added.email, &mut seen)?;
            if added.index > MAX_UINT || previous.is_some_and(|index| index >= added.index) {
                return Err(Denial::InvalidPage);
            }
            previous = Some(added.index);
        }
        Ok(())
    }
}

fn validate_change<'a>(
    binding: Binding,
    change: Change<'a>,
    seen: &mut HashSet<&'a str>,
) -> Result<(), Denial> {
    if change.binding != binding {
        return Err(Denial::Forbidden);
    }
    if !valid_id(change.id) || !seen.insert(change.id) {
        return Err(Denial::InvalidPage);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn proof() -> Proof<'static> {
        let b = binding();
        Proof {
            domain: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct_owner: true,
            signed_admin: false,
            signed_permissions: &[],
            admin: None,
        }
    }

    fn live(limit: usize) -> Live {
        Live {
            binding: binding(),
            status: Status::default(),
            policy: Some(Policy {
                tenant_id: 1,
                max_changes: limit,
            }),
            can_calculate_changes: true,
        }
    }

    fn cursor() -> Cursor {
        Cursor {
            state_sha256: Sha256::digest(b"Q.1").into(),
            query_sha256: [1; 32],
            anchor_sha256: Some(Sha256::digest(b"a-1").into()),
            expires_at: 20,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), cursor()).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            query: Query {
                query_sha256: [1; 32],
                up_to_id: Some("a-1"),
            },
            since_query_state: "Q.1",
            max_changes: None,
        }
    }

    fn page() -> Page<'static> {
        Page {
            binding: binding(),
            query: request().query,
            complete: true,
            old_query_state: "Q.1",
            new_query_state: "Q.2",
            expires_at: 30,
            removed: &[],
            added: &[],
        }
    }

    fn change(id: &str) -> Change<'_> {
        Change {
            binding: binding(),
            id,
        }
    }

    fn read(g: &mut Guard) -> Prepared {
        g.prepare(&proof(), live(MAX_CHANGES), request(), 1)
            .unwrap()
    }

    #[test]
    fn binding_precedes_observation_and_disclosure_on_both_paths() {
        let b = binding();
        assert!(matches!(
            Guard::new(
                Binding {
                    generation: Generation(0),
                    ..b
                },
                cursor()
            ),
            Err(Forbidden)
        ));
        assert!(matches!(
            Guard::new(Binding { tenant_id: 0, ..b }, cursor()),
            Err(Forbidden)
        ));
        let hold = Status {
            legal_hold: true,
            ..Status::default()
        };
        let held = Live {
            status: hold,
            ..live(1)
        };
        for foreign in [
            Binding { tenant_id: 9, ..b },
            Binding {
                account_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
        ] {
            let mut g = guard();
            let req = Request {
                binding: foreign,
                ..request()
            };
            assert!(matches!(g.prepare(&proof(), held, req, 0), Err(Forbidden)));
            assert_eq!(g.observe(foreign, hold), Err(Forbidden));
            let own = read(&mut g);
            let bad_page = Page {
                binding: foreign,
                ..page()
            };
            assert_eq!(g.accept(&proof(), held, own, &bad_page, 1), Err(Forbidden));
            let mut other = read(&mut g);
            other.binding = foreign;
            assert_eq!(g.observe(b, hold), Err(LegalHold));
            assert_eq!(
                g.accept(&proof(), live(1), other, &page(), 1),
                Err(Forbidden)
            );
            assert!(matches!(g.prepare(&proof(), held, req, 1), Err(Forbidden)));
            assert_eq!(g.observe(foreign, hold), Err(Forbidden));
        }
    }

    #[test]
    fn strongest_terminal_evidence_survives_missing_policy_clock_and_authority() {
        let mut g = guard();
        let mut status = Status {
            quarantined: true,
            ..Status::default()
        };
        let bad = Proof {
            domain: None,
            ..proof()
        };
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => status.disabled = true,
                Revoked => status.revoked = true,
                Compromised => status.compromised = true,
                Locked => status.locked = true,
                Immutable => status.immutable = true,
                LegalHold => status.legal_hold = true,
                _ => unreachable!(),
            }
            let snapshot = Live {
                policy: None,
                status,
                ..live(1)
            };
            assert_eq!(
                g.prepare(&bad, snapshot, request(), i64::MAX).err(),
                Some(reason)
            );
            assert_eq!(g.observe(binding(), Status::default()), Err(reason));
        }
        assert_eq!(
            g.observe(
                binding(),
                Status {
                    revoked: true,
                    ..Status::default()
                }
            ),
            Err(LegalHold)
        );
    }

    #[test]
    fn direct_authority_before_transient_quarantine_and_diagnostics() {
        let mut g = guard();
        let blocked = Live {
            status: Status {
                quarantined: true,
                ..Status::default()
            },
            policy: None,
            ..live(0)
        };
        let other = (binding().user_id, Generation(8));
        for bad in [
            Proof {
                direct_owner: false,
                ..proof()
            },
            Proof {
                domain: None,
                ..proof()
            },
            Proof {
                domain: Some(8),
                ..proof()
            },
            Proof {
                user: other,
                ..proof()
            },
            Proof {
                mailbox_actor: other,
                ..proof()
            },
            Proof {
                account: MailboxId::new(8).unwrap(),
                ..proof()
            },
            Proof {
                signed_admin: true,
                ..proof()
            },
        ] {
            assert_eq!(
                g.prepare(&bad, blocked, request(), -1).err(),
                Some(Forbidden)
            );
            let prepared = read(&mut g);
            assert_eq!(
                g.accept(&bad, blocked, prepared, &page(), i64::MAX),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.prepare(&proof(), blocked, request(), -1).err(),
            Some(Quarantined)
        );
        assert_eq!(read(&mut g).max_changes(), MAX_CHANGES);
    }

    #[test]
    fn exact_permission_classes_and_no_scope_splicing() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, table) = source
            .split_once("const PERM_CLASSES: &[(&str, &[&str])] = &[")
            .unwrap();
        let (body, _) = table.split_once("];").unwrap();
        let rows: Vec<_> = body.lines().filter_map(|s| s.split_once(", &[")).collect();
        assert_eq!(rows.len(), PERM_CLASSES.len());
        for ((name, allowed), (key, classes)) in PERM_CLASSES.iter().zip(rows) {
            assert_eq!(key.split('"').nth(1), Some(*name));
            assert_eq!(
                classes.split('"').skip(1).step_by(2).collect::<Vec<_>>(),
                *allowed
            );
        }

        let security = BTreeSet::from(["security".to_owned()]);
        let permissions: BTreeSet<_> = PERM_CLASSES
            .iter()
            .filter(|(_, classes)| classes.contains(&"security"))
            .map(|(name, _)| name.to_string())
            .collect();
        let admin = || Admin {
            actor: proof().user,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        let signed: Vec<_> = permissions.iter().cloned().collect();
        assert_eq!(admin().check(binding(), &signed), Ok(()));
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let wrong = BTreeSet::from(["mail.pipeline".to_owned()]);
        let impersonate = BTreeSet::from(["users.impersonate".to_owned()]);
        for bad in [
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                admin_scope: Some(2),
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
            Admin {
                permissions: &wrong,
                ..admin()
            },
            Admin {
                permissions: &impersonate,
                ..admin()
            },
        ] {
            let principal = Proof {
                signed_admin: true,
                admin: Some(bad),
                ..proof()
            };
            assert_eq!(
                guard().prepare(&principal, live(0), request(), -1).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            admin().check(binding(), &["users.impersonate".to_owned()]),
            Err(Forbidden)
        );
    }

    #[test]
    fn policy_tightens_even_on_denial_but_invalid_evidence_never_poisons() {
        let mut g = guard();
        for invalid in [
            live(0),
            live(MAX_CHANGES + 1),
            Live {
                policy: None,
                ..live(1)
            },
            Live {
                policy: Some(Policy {
                    tenant_id: 2,
                    max_changes: 1,
                }),
                ..live(1)
            },
        ] {
            assert_eq!(
                g.prepare(&proof(), invalid, request(), 9).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.prepare(&proof(), live(1), request(), now).err(),
                Some(InvalidTime)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (MAX_CHANGES, 0));
        let before = read(&mut g);
        assert_eq!(
            g.accept(&proof(), live(3), before, &page(), 1),
            Err(InvalidMaxChanges)
        );
        for n in [-1, 0, 4, i64::MAX] {
            let req = Request {
                max_changes: Some(n),
                ..request()
            };
            assert_eq!(
                g.prepare(&proof(), live(5), req, 1).err(),
                Some(InvalidMaxChanges)
            );
        }
        assert_eq!(read(&mut g).max_changes(), 3);
        assert_eq!(
            g.prepare(&proof(), live(1), request(), 0).err(),
            Some(InvalidTime)
        );
        assert_eq!(read(&mut g).max_changes(), 3);
        let unsupported = Live {
            can_calculate_changes: false,
            ..live(3)
        };
        assert_eq!(
            g.prepare(&proof(), unsupported, request(), 1).err(),
            Some(CannotCalculateChanges)
        );
        assert_eq!(
            g.prepare(&proof(), live(3), request(), 20).err(),
            Some(CannotCalculateChanges)
        );
        assert_eq!(
            g.prepare(&proof(), live(3), request(), 19).err(),
            Some(InvalidTime)
        );
    }

    #[test]
    fn strict_integer_limit_and_exact_hard_ceiling() {
        for wire in ["-0.0", "1.25", "1e0", "false", "\"\""] {
            assert!(serde_json::from_str::<Option<i64>>(wire).is_err());
        }
        let mut g = guard();
        let req = Request {
            max_changes: serde_json::from_str("500").unwrap(),
            ..request()
        };
        let ids: Vec<_> = (0..MAX_CHANGES).map(|n| n.to_string()).collect();
        let rows: Vec<_> = ids.iter().map(|id| change(id)).collect();
        let extra = [Added {
            email: change("extra"),
            index: 0,
        }];
        let full = Page {
            removed: &rows,
            ..page()
        };
        let over = Page {
            added: &extra,
            ..full
        };
        let prepared = g.prepare(&proof(), live(MAX_CHANGES), req, 0).unwrap();
        assert_eq!(
            g.accept(&proof(), live(MAX_CHANGES), prepared, &over, 0),
            Err(TooManyChanges)
        );
        let prepared = g.prepare(&proof(), live(MAX_CHANGES), req, 0).unwrap();
        assert_eq!(
            g.accept(&proof(), live(MAX_CHANGES), prepared, &full, 0),
            Ok(())
        );
    }

    #[test]
    fn revocation_during_read_blocks_publication_even_with_broken_policy() {
        let mut g = guard();
        let prepared = read(&mut g);
        let blocked = Live {
            status: Status {
                revoked: true,
                ..Status::default()
            },
            policy: None,
            ..live(1)
        };
        assert_eq!(
            g.accept(&proof(), blocked, prepared, &page(), i64::MAX),
            Err(Revoked)
        );
        assert_eq!(
            g.prepare(&proof(), live(1), request(), 1).err(),
            Some(Revoked)
        );
    }

    #[test]
    fn exact_query_anchor_and_opaque_state_on_request_and_result() {
        for bad in [
            Cursor {
                query_sha256: [0; 32],
                ..cursor()
            },
            Cursor {
                state_sha256: [0; 32],
                ..cursor()
            },
            Cursor {
                anchor_sha256: Some([0; 32]),
                ..cursor()
            },
            Cursor {
                expires_at: i64::MAX,
                ..cursor()
            },
        ] {
            assert_eq!(
                Guard::new(binding(), bad).err(),
                Some(CannotCalculateChanges)
            );
        }
        let mut g = guard();
        let q = request().query;
        for query in [
            Query {
                query_sha256: [2; 32],
                ..q
            },
            Query {
                up_to_id: None,
                ..q
            },
            Query {
                up_to_id: Some("A-1"),
                ..q
            },
        ] {
            let req = Request { query, ..request() };
            assert_eq!(
                g.prepare(&proof(), live(3), req, 1).err(),
                Some(CannotCalculateChanges)
            );
            let prepared = read(&mut g);
            assert_eq!(
                g.accept(&proof(), live(3), prepared, &Page { query, ..page() }, 1),
                Err(CannotCalculateChanges)
            );
        }
        for since in [
            "",
            "q.1",
            "Q.01",
            " Q.1",
            "Q.1 ",
            &"x".repeat(MAX_STATE_BYTES + 1),
        ] {
            let req = Request {
                since_query_state: since,
                ..request()
            };
            assert_eq!(
                g.prepare(&proof(), live(3), req, 1).err(),
                Some(CannotCalculateChanges)
            );
        }
        for bad in [
            Page {
                complete: false,
                ..page()
            },
            Page {
                old_query_state: "q.1",
                ..page()
            },
            Page {
                new_query_state: "",
                ..page()
            },
            Page {
                expires_at: 1,
                ..page()
            },
        ] {
            let prepared = read(&mut g);
            assert_eq!(
                g.accept(&proof(), live(3), prepared, &bad, 1),
                Err(CannotCalculateChanges)
            );
        }
        let mut full = Guard::new(
            binding(),
            Cursor {
                anchor_sha256: None,
                ..cursor()
            },
        )
        .unwrap();
        assert_eq!(
            full.prepare(&proof(), live(1), request(), 0).err(),
            Some(CannotCalculateChanges)
        );
        let req = Request {
            query: Query {
                up_to_id: None,
                ..q
            },
            ..request()
        };
        assert!(full.prepare(&proof(), live(1), req, 0).is_ok());
    }

    #[test]
    fn even_correctly_hashed_invisible_inputs_fail_without_echo() {
        for c in (0..=31)
            .chain(127..=159)
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef)
            .chain([
                0xa0, 0x34f, 0x115f, 0x1160, 0x200b, 0x202e, 0x2067, 0x3164, 0xffa0,
            ])
        {
            let token = format!("private{}text", char::from_u32(c).unwrap());
            assert!(!valid_id(&token));
            let digest = Sha256::digest(token.as_bytes()).into();
            let mut g = Guard::new(
                binding(),
                Cursor {
                    state_sha256: digest,
                    ..cursor()
                },
            )
            .unwrap();
            let req = Request {
                since_query_state: &token,
                ..request()
            };
            let err = g.prepare(&proof(), live(1), req, 0).err().unwrap();
            assert_eq!(format!("{err:?}"), "CannotCalculateChanges");
        }
    }

    #[test]
    fn charge_both_sides_of_a_move_and_never_truncate() {
        let mut g = guard();
        let removed = [change("a")];
        let added = [Added {
            email: change("a"),
            index: 0,
        }];
        let moved = Page {
            removed: &removed,
            added: &added,
            ..page()
        };
        let req = Request {
            max_changes: Some(1),
            ..request()
        };
        let small = g.prepare(&proof(), live(2), req, 0).unwrap();
        assert_eq!(
            g.accept(&proof(), live(2), small, &moved, 1),
            Err(TooManyChanges)
        );
        let prepared = read(&mut g);
        assert_eq!(g.accept(&proof(), live(2), prepared, &moved, 1), Ok(()));
        assert_eq!(
            g.prepare(&proof(), live(2), request(), 1).err(),
            Some(CannotCalculateChanges)
        );
    }

    #[test]
    fn failed_inventory_never_rotates_or_releases_a_partial_page() {
        let mut g = guard();
        let a = Added {
            email: change("a"),
            index: 1,
        };
        let b = Added {
            email: change("b"),
            index: 1,
        };
        let foreign = Binding {
            tenant_id: 2,
            ..binding()
        };
        let row = Change {
            binding: foreign,
            id: "a",
        };
        let prepared = read(&mut g);
        assert_eq!(
            g.accept(
                &proof(),
                live(MAX_CHANGES),
                prepared,
                &Page {
                    removed: &[row],
                    ..page()
                },
                1
            ),
            Err(Forbidden)
        );
        for bad in [
            Page {
                removed: &[change("a"), change("a")],
                ..page()
            },
            Page {
                removed: &[change("a\u{c}")],
                ..page()
            },
            Page {
                added: &[a, Added { index: 2, ..a }],
                ..page()
            },
            Page {
                added: &[a, b],
                ..page()
            },
            Page {
                added: &[Added {
                    index: u64::MAX,
                    ..b
                }],
                ..page()
            },
            Page {
                added: &[a],
                new_query_state: "Q.1",
                expires_at: 20,
                ..page()
            },
        ] {
            let prepared = read(&mut g);
            assert_eq!(
                g.accept(&proof(), live(MAX_CHANGES), prepared, &bad, 1),
                Err(InvalidPage)
            );
        }
        let prepared = read(&mut g);
        let noop = Page {
            new_query_state: "Q.1",
            expires_at: 20,
            ..page()
        };
        assert_eq!(
            g.accept(&proof(), live(MAX_CHANGES), prepared, &noop, 1),
            Ok(())
        );
    }

    #[test]
    fn stale_reads_replays_and_expired_history_are_scoped_to_one_cursor() {
        let mut g = guard();
        let stale = read(&mut g);
        let prepared = read(&mut g);
        assert_eq!(
            g.accept(&proof(), live(MAX_CHANGES), prepared, &page(), 1),
            Ok(())
        );
        assert_eq!(
            g.accept(&proof(), live(MAX_CHANGES), stale, &page(), 1),
            Err(CannotCalculateChanges)
        );

        let req = Request {
            since_query_state: "Q.2",
            ..request()
        };
        let replay = Page {
            old_query_state: "Q.2",
            new_query_state: "Q.1",
            ..page()
        };
        let prepared = g.prepare(&proof(), live(1), req, 2).unwrap();
        assert_eq!(
            g.accept(&proof(), live(1), prepared, &replay, 2),
            Err(CannotCalculateChanges)
        );
        let mut independent = guard();
        assert_eq!(read(&mut independent).max_changes(), MAX_CHANGES);

        g.retired.resize(MAX_RETIRED, (state("other").unwrap(), 20));
        let next = Page {
            new_query_state: "Q.3",
            ..replay
        };
        let prepared = g.prepare(&proof(), live(1), req, 2).unwrap();
        assert_eq!(
            g.accept(&proof(), live(1), prepared, &next, 2),
            Err(Capacity)
        );
        let prepared = g.prepare(&proof(), live(1), req, 20).unwrap();
        assert_eq!(g.accept(&proof(), live(1), prepared, &next, 20), Ok(()));
        assert_eq!(g.retired.len(), 1);
    }
}

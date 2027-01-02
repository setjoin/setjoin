//! Preflight Send on Behalf for an ownerless shared mailbox under the grant lock.
//! Keep one guard per trusted binding. Rotate the generation on replacement,
//! revocation or loss of the guard. Resolve principals and directory joins
//! afresh, including at queued handoff. The reducer owns durable grants, replay
//! receipts, revocation and audit. Never reuse a successful decision.
#![forbid(unsafe_code)]

pub use crate::mailbox_send_as_audit_guard::Binding;
use crate::recoverable_items::Hold;
pub use crate::shared_delegation_depth_guard::{
    Grant as DirectoryGrant, MAX_DELEGATES_PER_MAILBOX, MAX_GRANTS,
};
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
pub const MAX_REPLAYS: usize = 4096;
const MANAGE: &str = "sharing.manage";

// Security column of admin-identity's private roles::PERM_CLASSES. Shared
// reads are compatible, but only sharing.manage permits a change.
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
    MANAGE,
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_delegates: usize,
}

/// A trusted directory join. An absent owner must mean confirmed ownerless.
/// Expiry is an exclusive Unix second. Renewals need a fresh generation.
#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub directory: DirectoryGrant,
    pub expires_at: i64,
}

/// Report independently known fences even on a partial read. None means
/// unknown. The roster contains all Send-on-Behalf grants before insertion
/// or at handoff, including the selected grant only at handoff.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub compromised: Option<bool>,
    pub revoked: Option<bool>,
    pub disabled: Option<bool>,
    pub quarantined: Option<bool>,
    pub policy: Option<Policy>,
    pub roster: Option<&'a [Grant]>,
    /// Canonical addresses resolved for this binding, independent of headers.
    pub mailbox_address: &'a str,
    pub delegate_address: &'a str,
}

/// Supply every occurrence of each final unfolded field. The trusted handoff
/// binds a stable, nonzero operation digest and exclusive deadline to this
/// submission across retries. Never take either from message headers.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub binding: Binding,
    pub from: &'a [&'a str],
    pub sender: &'a [&'a str],
    pub digest: [u8; 32],
    pub valid_until: i64,
}

/// Internal codes only. Expose a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Expired,
    Quarantined,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    MailboxLimit,
    DuplicateDelegate,
    InvalidOriginator,
    InvalidDigest,
    Replay,
    ReplayLimit,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Session {
    identity: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Session {
    fn require_direct_user(
        self,
        tenant: i64,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.identity != authority
            || self.identity.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize_delegate(
        self,
        binding: Binding,
        identity: (ActorId, Generation),
        mailbox: MailboxId,
        direct: bool,
        authority: &MailboxAuthority,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id, identity)?;
        if !direct
            || mailbox != binding.mailbox_id
            || identity != (binding.delegate_id, binding.generation)
            || !matches!(authority, MailboxAuthority::Delegated(rights)
                if rights.contains(&DelegatePermission::SendOnBehalf))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Manager<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_manage: bool,
}

impl<'a> From<&'a AdminPrincipal> for Manager<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            identity: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            global_manage: admin.global_any(&[MANAGE]),
        }
    }
}

impl Manager<'_> {
    fn authorize(
        &self,
        user: Session,
        binding: Binding,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        user.require_direct_user(tenant, self.identity)?;
        // Require a tenant assignment. With multiple roles an unrelated
        // assignment could supply the unconfined bit for a confined grant.
        if self.identity.0 == binding.delegate_id
            || self.admin_scope != Some(tenant)
            || self.global_manage
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(MANAGE)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !check_reach(self.identity.0, binding)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxSharedSendOnBehalfGuard {
    binding: Binding,
    ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
    expires_at: Option<i64>,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxSharedSendOnBehalfGuard {
    /// Pin the tenant ceiling separately from the live mailbox policy.
    pub fn new(binding: Binding, ceiling: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_DELEGATES_PER_MAILBOX).contains(&ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            expires_at: None,
            used: Vec::new(),
        })
    }

    /// Clockless, trusted observation only. A stronger fence supersedes an
    /// earlier one. A clear or incomplete read can never reopen a generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.compromised == Some(true), Denial::Compromised),
            (live.revoked == Some(true), Denial::Revoked),
            (live.disabled == Some(true), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        self.terminal.map_or(Ok(()), Err)
    }

    fn preflight(
        &mut self,
        binding: Binding,
        live: &Snapshot<'_>,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        self.observe(live)?;
        authorize(binding)?;
        if live.quarantined == Some(true) {
            return Err(Denial::Quarantined);
        }
        if live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
            || live.compromised != Some(false)
            || live.revoked != Some(false)
            || live.disabled != Some(false)
            || live.quarantined != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        Ok(())
    }

    fn policy(&mut self, live: &Snapshot<'_>, now: i64) -> Result<Policy, Denial> {
        let policy = live
            .policy
            .filter(|p| p.binding == self.binding && (1..=self.ceiling).contains(&p.max_delegates))
            .ok_or(Denial::InvalidPolicy)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if self.expires_at.is_some_and(|end| now >= end) {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        Ok(policy)
    }

    /// Propose one directory-resolved grant. Check live administrator reach
    /// over this exact binding in the same transaction as the insertion.
    pub fn grant(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Grant,
        now: i64,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<(), Denial> {
        self.grant_with(live, request, now, |binding| {
            Manager::from(admin).authorize(Session::from(user), binding, check_reach)
        })
    }

    fn grant_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Grant,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(request.binding, live, authorize)?;
        let policy = self.policy(live, now)?;
        if self.expires_at.is_some() {
            return Err(Denial::DuplicateDelegate);
        }
        if request.expires_at <= now {
            return Err(Denial::InvalidTime);
        }
        live.check_addresses()?;
        policy.check_roster(live.roster, now, Some(request))?;
        self.last_now = now;
        self.expires_at = Some(request.expires_at);
        Ok(())
    }

    /// Close this generation even if the send policy or roster is unavailable.
    /// Persist the revocation under the same lock before reporting success.
    pub fn revoke(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        binding: Binding,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<(), Denial> {
        self.revoke_with(live, binding, |target| {
            Manager::from(admin).authorize(Session::from(user), target, check_reach)
        })
    }

    fn revoke_with(
        &mut self,
        live: &Snapshot<'_>,
        binding: Binding,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(binding, live, authorize)?;
        self.terminal = Some(Denial::Revoked);
        Ok(())
    }

    /// Check the actual rendered originators and consume this handoff key.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        request: Submission<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.send_with(live, request, now, |binding| {
            Session::from(user).authorize_delegate(
                binding,
                (mailbox.actor(), mailbox.generation()),
                mailbox.mailbox(),
                mailbox.impersonator().is_none() && mailbox.agent_grant_id().is_none(),
                mailbox.authority(),
            )
        })
    }

    fn send_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Submission<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(request.binding, live, authorize)?;
        let policy = self.policy(live, now)?;
        let end = self.expires_at.ok_or(Denial::Forbidden)?;
        let expiry = policy.check_roster(live.roster, now, None)?;
        if expiry > end {
            return Err(Denial::InvalidPolicy);
        }
        self.last_now = now;
        self.expires_at = Some(expiry);
        if now >= expiry {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        request.check_headers(live)?;
        if request.valid_until <= now || request.valid_until > expiry {
            return Err(Denial::InvalidTime);
        }
        let key = CtOutput::<Sha256>::new(request.digest.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        self.used.retain(|(_, until)| *until > now);
        if self.used.iter().any(|(seen, _)| seen == &key) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::ReplayLimit);
        }
        self.used
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        self.used.push((key, request.valid_until));
        Ok(())
    }
}

impl Grant {
    fn validate(self, target: Binding) -> Result<(), Denial> {
        let row = self.directory;
        let tenant = target.tenant_id;
        if self.binding.tenant_id != tenant
            || self.binding.mailbox_id != target.mailbox_id
            || self.binding.generation == Generation(0)
            || row.tenant_id != tenant
            || row.mailbox.tenant_id != tenant
            || row.mailbox.mailbox_id != target.mailbox_id
            || !row.mailbox_enabled
            || row.owner.is_some()
            || row.delegate.tenant_id != tenant
            || row.delegate.actor_id != self.binding.delegate_id
            || !row.delegate.active
            || row.guest
            || row.agent
            || row.permission != DelegatePermission::SendOnBehalf
        {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_TIME).contains(&self.expires_at) {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }
}

impl Policy {
    /// Count the proposed grant exactly once. Expired rows for other
    /// generations occupy no slot. Never accept a repeated exact binding.
    fn check_roster(
        self,
        roster: Option<&[Grant]>,
        now: i64,
        proposed: Option<Grant>,
    ) -> Result<i64, Denial> {
        let rows = roster.ok_or(Denial::Unavailable)?;
        let count = rows
            .len()
            .checked_add(usize::from(proposed.is_some()))
            .ok_or(Denial::Unavailable)?;
        if count > MAX_GRANTS {
            return Err(Denial::Unavailable);
        }
        let mut bindings = HashSet::new();
        bindings
            .try_reserve(count)
            .map_err(|_| Denial::AllocationFailed)?;
        let mut active = HashSet::new();
        active
            .try_reserve(count.min(self.max_delegates))
            .map_err(|_| Denial::AllocationFailed)?;
        let mut expiry = None;
        for row in rows.iter().copied().chain(proposed) {
            row.validate(self.binding)?;
            if !bindings.insert((row.binding.delegate_id, row.binding.generation.0)) {
                return Err(Denial::DuplicateDelegate);
            }
            if row.binding == self.binding {
                expiry = Some(row.expires_at);
            }
            if row.expires_at <= now {
                continue;
            }
            if active.len() >= self.max_delegates {
                return Err(Denial::MailboxLimit);
            }
            if !active.insert(row.binding.delegate_id) {
                return Err(Denial::DuplicateDelegate);
            }
        }
        expiry.ok_or(Denial::Forbidden)
    }
}

impl Snapshot<'_> {
    fn check_addresses(&self) -> Result<(), Denial> {
        validate_address(self.mailbox_address)?;
        validate_address(self.delegate_address)?;
        if self
            .mailbox_address
            .eq_ignore_ascii_case(self.delegate_address)
        {
            return Err(Denial::InvalidOriginator);
        }
        Ok(())
    }
}

impl Submission<'_> {
    fn check_headers(self, live: &Snapshot<'_>) -> Result<(), Denial> {
        live.check_addresses()?;
        if !single_address(self.from, live.mailbox_address)
            || !single_address(self.sender, live.delegate_address)
        {
            return Err(Denial::InvalidOriginator);
        }
        Ok(())
    }
}

// Accept one bare or angle-enclosed address. Only ordinary ASCII spaces may
// surround it. No display names, comments, lists, controls or Unicode folding.
fn single_address(fields: &[&str], expected: &str) -> bool {
    let [value] = fields else {
        return false;
    };
    if value.len() > 998 {
        return false;
    }
    let field = value.trim_matches(' ');
    let address = field
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(field);
    address.eq_ignore_ascii_case(expected)
}

fn validate_address(value: &str) -> Result<(), Denial> {
    use Denial::InvalidOriginator;

    if value.len() > 254 {
        return Err(InvalidOriginator);
    }
    let (local, domain) = value.split_once('@').ok_or(InvalidOriginator)?;
    if local.len() > 64
        || !local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return Err(InvalidOriginator);
    }

    // Authz parses HTTPS hosts with the url crate. Forbid all IP forms,
    // including shortened, octal and hexadecimal IPv4, even when public.
    let (_, last) = domain.rsplit_once('.').ok_or(InvalidOriginator)?;
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidOriginator);
    }
    let mut url = String::new();
    let size = "https://"
        .len()
        .checked_add(domain.len())
        .ok_or(InvalidOriginator)?;
    url.try_reserve_exact(size)
        .map_err(|_| Denial::AllocationFailed)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(InvalidOriginator);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::{Grantee, Mailbox};
    use DelegatePermission::{FullAccess, SendAs, SendOnBehalf};
    use Denial::*;

    type Guard = MailboxSharedSendOnBehalfGuard;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(8).unwrap(),
            delegate_id: actor(9),
            generation: Generation(10),
        }
    }

    fn row() -> Grant {
        let b = binding();
        Grant {
            binding: b,
            expires_at: 100,
            directory: DirectoryGrant {
                tenant_id: b.tenant_id,
                mailbox: Mailbox {
                    tenant_id: b.tenant_id,
                    mailbox_id: b.mailbox_id,
                },
                mailbox_enabled: true,
                owner: None,
                delegate: Grantee {
                    tenant_id: b.tenant_id,
                    actor_id: b.delegate_id,
                    active: true,
                },
                guest: false,
                agent: false,
                permission: SendOnBehalf,
            },
        }
    }

    fn live(rows: &[Grant]) -> Snapshot<'_> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            compromised: Some(false),
            revoked: Some(false),
            disabled: Some(false),
            quarantined: Some(false),
            policy: Some(Policy {
                binding: binding(),
                max_delegates: 2,
            }),
            roster: Some(rows),
            mailbox_address: "shared@example.test",
            delegate_address: "delegate@example.test",
        }
    }

    fn submission() -> Submission<'static> {
        Submission {
            binding: binding(),
            from: &[" <Shared@EXAMPLE.test> "],
            sender: &["delegate@example.test"],
            digest: [1; 32],
            valid_until: 50,
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    fn deny(_: Binding) -> Result<(), Denial> {
        Err(Forbidden)
    }

    fn guard() -> Guard {
        Guard::new(binding(), 2).unwrap()
    }

    fn granted() -> Guard {
        let mut guard = guard();
        guard.grant_with(&live(&[]), row(), 0, allow).unwrap();
        guard
    }

    #[test]
    fn foreign_requests_neither_observe_nor_disclose_fences() {
        let b = binding();
        let mut held = live(&[]);
        held.hold = Some(Hold::Discovery);
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(2).unwrap(),
                ..b
            },
            Binding {
                delegate_id: actor(1),
                ..b
            },
            Binding {
                generation: Generation(11),
                ..b
            },
        ] {
            let mut g = guard();
            let mut quarantine = live(&[]);
            quarantine.quarantined = Some(true);
            let request = Submission {
                binding: other,
                ..submission()
            };
            let grant = Grant {
                binding: other,
                ..row()
            };
            assert_eq!(g.send_with(&held, request, 0, allow), Err(InvalidScope));
            assert_eq!(g.grant_with(&held, grant, 0, deny), Err(InvalidScope));
            assert_eq!(g.revoke_with(&quarantine, other, allow), Err(InvalidScope));
            let foreign = Snapshot {
                binding: other,
                ..held
            };
            assert_eq!(g.observe(&foreign), Err(InvalidScope));
            assert_eq!(g.observe(&live(&[])), Ok(()));
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.observe(&foreign), Err(InvalidScope));
            assert_eq!(g.send_with(&held, request, 0, deny), Err(InvalidScope));
            assert_eq!(g.revoke_with(&held, other, deny), Err(InvalidScope));
            assert_eq!(g.grant_with(&held, grant, 0, allow), Err(InvalidScope));
        }
    }

    #[test]
    fn clockless_observation_upgrades_and_never_downgrades() {
        let mut g = guard();
        let empty = Snapshot {
            policy: None,
            roster: None,
            locked: None,
            ..live(&[])
        };
        for (evidence, expected) in [
            (
                Snapshot {
                    disabled: Some(true),
                    ..empty
                },
                Disabled,
            ),
            (
                Snapshot {
                    revoked: Some(true),
                    ..empty
                },
                Revoked,
            ),
            (
                Snapshot {
                    compromised: Some(true),
                    ..empty
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..empty
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..empty
                },
                Immutable,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    revoked: Some(true),
                    ..empty
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.send_with(&evidence, submission(), i64::MAX, deny),
                Err(expected)
            );
            assert_eq!(g.observe(&live(&[])), Err(expected));
            assert_eq!(
                g.observe(&Snapshot {
                    disabled: Some(true),
                    ..empty
                }),
                Err(expected)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        for snapshot in [
            Snapshot {
                quarantined: Some(true),
                ..live(&[])
            },
            Snapshot {
                policy: None,
                ..live(&[])
            },
            Snapshot {
                roster: None,
                ..live(&[])
            },
            Snapshot {
                hold: None,
                ..live(&[])
            },
        ] {
            assert_eq!(
                g.grant_with(&snapshot, row(), i64::MAX, deny),
                Err(Forbidden)
            );
            assert_eq!(
                g.send_with(&snapshot, submission(), -1, deny),
                Err(Forbidden)
            );
            assert_eq!(g.revoke_with(&snapshot, binding(), deny), Err(Forbidden));
        }
        let quarantine = Snapshot {
            quarantined: Some(true),
            ..live(&[])
        };
        assert_eq!(g.grant_with(&quarantine, row(), 1, allow), Err(Quarantined));
        assert_eq!(g.grant_with(&live(&[]), row(), 0, allow), Ok(()));
        assert_eq!(
            g.send_with(&quarantine, submission(), 1, allow),
            Err(Quarantined)
        );
        let rows = [row()];
        let clear = live(&rows);
        for partial in [
            Snapshot {
                hold: None,
                ..clear
            },
            Snapshot {
                immutable: None,
                ..clear
            },
            Snapshot {
                locked: None,
                ..clear
            },
            Snapshot {
                compromised: None,
                ..clear
            },
            Snapshot {
                revoked: None,
                ..clear
            },
            Snapshot {
                disabled: None,
                ..clear
            },
            Snapshot {
                quarantined: None,
                ..clear
            },
            Snapshot {
                roster: None,
                ..clear
            },
        ] {
            assert_eq!(
                g.send_with(&partial, submission(), 1, allow),
                Err(Unavailable)
            );
        }
        assert_eq!(g.send_with(&clear, submission(), 1, allow), Ok(()));
    }

    #[test]
    fn only_an_authorized_revocation_closes_the_generation() {
        let mut g = granted();
        let broken = Snapshot {
            policy: None,
            roster: None,
            ..live(&[])
        };
        assert_eq!(g.revoke_with(&broken, binding(), deny), Err(Forbidden));
        assert_eq!(g.send_with(&live(&[row()]), submission(), 0, allow), Ok(()));
        assert_eq!(g.revoke_with(&broken, binding(), allow), Ok(()));
        assert_eq!(
            g.send_with(&live(&[row()]), submission(), 0, allow),
            Err(Revoked)
        );
        assert_eq!(g.grant_with(&live(&[]), row(), 0, allow), Err(Revoked));
        assert_eq!(
            g.observe(&Snapshot {
                hold: Some(Hold::Discovery),
                ..broken
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn rejects_invalid_bounds_without_poisoning_time_or_expiry() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(bad, 1), Err(InvalidScope)));
        }
        for cap in [0, MAX_DELEGATES_PER_MAILBOX + 1, usize::MAX] {
            assert!(matches!(Guard::new(b, cap), Err(InvalidPolicy)));
        }
        assert!(Guard::new(b, MAX_DELEGATES_PER_MAILBOX).is_ok());
        let mut g = granted();
        let rows = [row()];
        let ok = live(&rows);
        for cap in [0, 3, usize::MAX] {
            let bad = Snapshot {
                policy: Some(Policy {
                    binding: b,
                    max_delegates: cap,
                }),
                ..ok
            };
            assert_eq!(
                g.send_with(&bad, submission(), MAX_TIME, allow),
                Err(InvalidPolicy)
            );
        }
        let mut bad = ok;
        bad.policy.as_mut().unwrap().binding.generation = Generation(11);
        assert_eq!(
            g.send_with(&bad, submission(), MAX_TIME, allow),
            Err(InvalidPolicy)
        );
        for now in [-1, MAX_TIME + 1, i64::MAX] {
            assert_eq!(g.send_with(&ok, submission(), now, allow), Err(InvalidTime));
        }
        assert_eq!(g.send_with(&ok, submission(), 4, allow), Ok(()));
        assert_eq!(g.send_with(&ok, submission(), 3, allow), Err(InvalidTime));
        let shorter = Grant {
            expires_at: 60,
            ..row()
        };
        assert_eq!(
            g.send_with(&live(&[shorter]), submission(), 5, allow),
            Err(Replay)
        );
        assert_eq!(g.send_with(&ok, submission(), 6, allow), Err(InvalidPolicy));
        assert_eq!(g.send_with(&ok, submission(), 60, allow), Err(Expired));
        assert_eq!(g.send_with(&ok, submission(), 5, allow), Err(Expired));
    }

    #[test]
    fn an_invalid_grant_cannot_advance_the_clock_or_extend_a_generation() {
        let mut g = guard();
        for expires_at in [-1, 0, 25, MAX_TIME + 1, i64::MAX] {
            let invalid = Grant {
                expires_at,
                ..row()
            };
            assert_eq!(
                g.grant_with(&live(&[]), invalid, 25, allow),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.grant_with(&live(&[]), row(), 0, allow), Ok(()));
        let longer = Grant {
            expires_at: 101,
            ..row()
        };
        assert_eq!(
            g.send_with(&live(&[longer]), submission(), 25, allow),
            Err(InvalidPolicy)
        );
        assert_eq!(g.send_with(&live(&[row()]), submission(), 1, allow), Ok(()));
        let ended = Grant {
            expires_at: 2,
            ..row()
        };
        assert_eq!(
            g.send_with(&live(&[ended]), submission(), 2, allow),
            Err(Expired)
        );
        assert_eq!(g.observe(&live(&[])), Err(Expired));
    }

    #[test]
    fn complete_roster_requires_exact_current_eligible_grant() {
        let r = row();
        let d = r.directory;
        let mut g = granted();
        assert_eq!(
            guard().send_with(&live(&[r]), submission(), 0, allow),
            Err(Forbidden)
        );
        assert_eq!(
            g.grant_with(&live(&[]), r, 0, allow),
            Err(DuplicateDelegate)
        );
        for bad in [
            DirectoryGrant { tenant_id: 8, ..d },
            DirectoryGrant {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..d.mailbox
                },
                ..d
            },
            DirectoryGrant {
                mailbox_enabled: false,
                ..d
            },
            DirectoryGrant {
                owner: Some(d.delegate),
                ..d
            },
            DirectoryGrant {
                delegate: Grantee {
                    tenant_id: 8,
                    ..d.delegate
                },
                ..d
            },
            DirectoryGrant {
                delegate: Grantee {
                    actor_id: actor(1),
                    ..d.delegate
                },
                ..d
            },
            DirectoryGrant {
                delegate: Grantee {
                    active: false,
                    ..d.delegate
                },
                ..d
            },
            DirectoryGrant { guest: true, ..d },
            DirectoryGrant { agent: true, ..d },
            DirectoryGrant {
                permission: SendAs,
                ..d
            },
            DirectoryGrant {
                permission: FullAccess,
                ..d
            },
        ] {
            let bad = Grant {
                directory: bad,
                ..r
            };
            assert_eq!(
                guard().grant_with(&live(&[]), bad, 0, allow),
                Err(Forbidden)
            );
            assert_eq!(
                g.send_with(&live(&[bad]), submission(), 0, allow),
                Err(Forbidden)
            );
        }
        let mut other = r;
        other.binding.generation = Generation(11);
        assert_eq!(
            g.send_with(&live(&[other]), submission(), 0, allow),
            Err(Forbidden)
        );
        assert_eq!(
            g.send_with(&live(&[r, other]), submission(), 0, allow),
            Err(DuplicateDelegate)
        );
        assert_eq!(
            guard().grant_with(&live(&[r]), r, 0, allow),
            Err(DuplicateDelegate)
        );
        other.binding.delegate_id = actor(2);
        other.directory.delegate.actor_id = actor(2);
        let mut third = other;
        third.binding.delegate_id = actor(3);
        third.directory.delegate.actor_id = actor(3);
        let rows = [r, other, third];
        assert_eq!(
            g.send_with(&live(&rows), submission(), 0, allow),
            Err(MailboxLimit)
        );
        assert_eq!(
            guard().grant_with(&live(&[other, third]), r, 0, allow),
            Err(MailboxLimit)
        );
        third.expires_at = 1;
        assert_eq!(
            guard().grant_with(&live(&[other, third]), r, 1, allow),
            Ok(())
        );
        assert_eq!(
            g.send_with(&live(&[r, other, third]), submission(), 1, allow),
            Ok(())
        );
        let mut over = vec![r; MAX_GRANTS];
        assert_eq!(
            guard().grant_with(&live(&over), r, 0, allow),
            Err(Unavailable)
        );
        over.push(r);
        assert_eq!(
            g.send_with(&live(&over), submission(), 2, allow),
            Err(Unavailable)
        );
    }

    #[test]
    fn conflicting_expiries_for_another_binding_reject_grant_and_handoff() {
        let mut other = row();
        other.binding.delegate_id = actor(2);
        other.directory.delegate.actor_id = actor(2);
        let mut expired = Grant {
            expires_at: 1,
            ..other
        };
        let mut g = granted();
        for [a, b] in [[other, expired], [expired, other]] {
            assert_eq!(
                guard().grant_with(&live(&[a, b]), row(), 1, allow),
                Err(DuplicateDelegate)
            );
            assert_eq!(
                g.send_with(&live(&[row(), a, b]), submission(), 1, allow),
                Err(DuplicateDelegate)
            );
        }
        expired.binding.generation = Generation(9);
        assert_eq!(
            g.send_with(&live(&[row(), other, expired]), submission(), 1, allow),
            Ok(())
        );
    }

    #[test]
    fn headers_must_uniquely_attribute_two_distinct_directory_addresses() {
        let s = submission();
        let l = live(&[]);
        assert_eq!(s.check_headers(&l), Ok(()));
        for bad in [
            Submission { from: &[], ..s },
            Submission { sender: &[], ..s },
            Submission {
                sender: s.from,
                ..s
            },
            Submission {
                from: s.sender,
                ..s
            },
            Submission {
                from: s.sender,
                sender: s.from,
                ..s
            },
            Submission {
                from: &["shared@example.test", "shared@example.test"],
                ..s
            },
            Submission {
                sender: &["delegate@example.test", "delegate@example.test"],
                ..s
            },
            Submission {
                from: &["Team <shared@example.test>"],
                ..s
            },
            Submission {
                sender: &["delegate@example.test,other@example.test"],
                ..s
            },
            Submission {
                from: &["shared@example.test\r\nSender: x@example.test"],
                ..s
            },
        ] {
            assert_eq!(bad.check_headers(&l), Err(InvalidOriginator));
        }
        for bad in [
            "",
            "a..b@example.test",
            ".a@example.test",
            "local@localhost",
            "local@0x7f.01",
            "a@8.8.8.8",
            "a@[::ffff:8.8.8.8]",
            "a@xn--a.test",
            "a@bad-.test",
            "a@bad.test.",
            "a@bad.test:443",
            "a@b.test@c.test",
            &"x".repeat(255),
            &format!("{}@example.test", "x".repeat(65)),
        ] {
            assert_eq!(validate_address(bad), Err(InvalidOriginator));
        }
        let same = Snapshot {
            delegate_address: "SHARED@EXAMPLE.TEST",
            ..l
        };
        assert_eq!(
            guard().grant_with(&same, row(), 0, allow),
            Err(InvalidOriginator)
        );
        assert_eq!(
            Submission {
                sender: s.from,
                ..s
            }
            .check_headers(&same),
            Err(InvalidOriginator)
        );
        let long = format!("{}shared@example.test", " ".repeat(998));
        assert_eq!(
            Submission {
                from: &[&long],
                ..s
            }
            .check_headers(&l),
            Err(InvalidOriginator)
        );
    }

    #[test]
    fn controls_bidi_fillers_and_selectors_are_never_trimmed_or_normalized() {
        let s = submission();
        let l = live(&[]);
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{2003}', '\u{200b}',
                '\u{200f}', '\u{2028}', '\u{202e}', '\u{2066}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let from = format!("{c}shared@example.test");
            let sender = format!("delegate@example.test{c}");
            assert_eq!(
                Submission {
                    from: &[&from],
                    ..s
                }
                .check_headers(&l),
                Err(InvalidOriginator)
            );
            assert_eq!(
                Submission {
                    sender: &[&sender],
                    ..s
                }
                .check_headers(&l),
                Err(InvalidOriginator)
            );
            assert_eq!(validate_address(&from), Err(InvalidOriginator));
            assert_eq!(validate_address(&sender), Err(InvalidOriginator));
        }
    }

    #[test]
    fn replay_is_scoped_bounded_and_reclaims_only_expired_keys() {
        let mut g = granted();
        let rows = [row()];
        let l = live(&rows);
        let s = submission();
        for until in [0, -1, 101, i64::MAX] {
            let invalid = Submission {
                valid_until: until,
                ..s
            };
            assert_eq!(g.send_with(&l, invalid, 0, allow), Err(InvalidTime));
        }
        let zero = Submission {
            digest: [0; 32],
            ..s
        };
        assert_eq!(g.send_with(&l, zero, 0, allow), Err(InvalidDigest));
        let malformed = Submission { sender: &[], ..s };
        assert_eq!(g.send_with(&l, malformed, 0, allow), Err(InvalidOriginator));
        assert_eq!(g.send_with(&l, s, 0, allow), Ok(()));
        assert_eq!(g.send_with(&l, s, 0, allow), Err(Replay));
        let second = Submission {
            digest: [2; 32],
            valid_until: 80,
            ..s
        };
        assert_eq!(g.send_with(&l, second, 1, allow), Ok(()));
        g.used
            .resize_with(MAX_REPLAYS, || (CtOutput::new([3; 32].into()), 70));
        let third = Submission {
            digest: [4; 32],
            valid_until: 90,
            ..s
        };
        assert_eq!(g.send_with(&l, third, 49, allow), Err(ReplayLimit));
        assert_eq!(g.send_with(&l, third, 50, allow), Ok(()));
        assert_eq!(g.send_with(&l, s, 50, allow), Err(InvalidTime));
        assert_eq!(g.send_with(&l, second, 70, allow), Err(Replay));
        assert_eq!(g.used.len(), 2);
        assert_eq!(g.send_with(&l, s, 1, allow), Err(InvalidTime));
    }

    fn session() -> Session {
        Session {
            identity: (binding().delegate_id, binding().generation),
            domain: Some(binding().tenant_id),
            direct: true,
        }
    }

    #[test]
    fn sealed_direct_delegate_and_explicit_right_are_required() {
        let b = binding();
        let user = session();
        let right = MailboxAuthority::Delegated(BTreeSet::from([SendOnBehalf]));
        let check = |u: Session, id, mailbox, direct, authority: &MailboxAuthority| {
            u.authorize_delegate(b, id, mailbox, direct, authority)
        };
        for invalid in [
            Session {
                domain: None,
                ..user
            },
            Session {
                domain: Some(8),
                ..user
            },
            Session {
                direct: false,
                ..user
            },
            Session {
                identity: (actor(1), b.generation),
                ..user
            },
            Session {
                identity: (b.delegate_id, Generation(0)),
                ..user
            },
            Session {
                identity: (b.delegate_id, Generation(11)),
                ..user
            },
        ] {
            assert_eq!(
                check(invalid, invalid.identity, b.mailbox_id, true, &right),
                Err(Forbidden)
            );
        }
        for authority in [
            MailboxAuthority::Owner,
            MailboxAuthority::Delegated(BTreeSet::from([SendAs, FullAccess])),
        ] {
            assert_eq!(
                check(user, user.identity, b.mailbox_id, true, &authority),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(user, user.identity, b.mailbox_id, false, &right),
            Err(Forbidden)
        );
        assert_eq!(
            check(user, (actor(1), b.generation), b.mailbox_id, true, &right),
            Err(Forbidden)
        );
        assert_eq!(
            check(
                user,
                user.identity,
                MailboxId::new(1).unwrap(),
                true,
                &right
            ),
            Err(Forbidden)
        );
        assert_eq!(
            check(user, user.identity, b.mailbox_id, true, &right),
            Ok(())
        );
    }

    #[test]
    fn manager_is_independent_scoped_and_security_only() {
        let b = binding();
        let user = Session {
            identity: (actor(2), Generation(3)),
            ..session()
        };
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let manager = Manager {
            identity: user.identity,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
            global_manage: false,
        };
        let check =
            |manager: &Manager<'_>, user| manager.authorize(user, b, |_, target| target == b);
        assert_eq!(check(&manager, user), Ok(()));
        assert_eq!(manager.authorize(user, b, |_, _| false), Err(Forbidden));
        assert_eq!(check(&manager, session()), Err(Forbidden));
        assert_eq!(
            check(
                &Manager {
                    identity: session().identity,
                    ..manager
                },
                session()
            ),
            Err(Forbidden)
        );
        for bad in [
            Manager {
                admin_scope: Some(8),
                ..manager
            },
            Manager {
                admin_scope: None,
                ..manager
            },
            Manager {
                global_manage: true,
                ..manager
            },
            Manager {
                unconfined: false,
                ..manager
            },
            Manager {
                roles: 0,
                ..manager
            },
            Manager {
                roles: 2,
                ..manager
            },
            Manager {
                classes: None,
                ..manager
            },
            Manager {
                classes: Some(&mixed),
                ..manager
            },
        ] {
            assert_eq!(check(&bad, user), Err(Forbidden));
        }
        for keys in [
            vec!["sharing.read"],
            vec![MANAGE, "users.impersonate"],
            vec![MANAGE, "users.create"],
            vec![MANAGE, "sharing.manage.extra"],
        ] {
            let permissions = keys.into_iter().map(str::to_owned).collect();
            assert_eq!(
                check(
                    &Manager {
                        permissions: &permissions,
                        ..manager
                    },
                    user
                ),
                Err(Forbidden)
            );
        }
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let catalog: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(catalog, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = catalog.into_iter().map(str::to_owned).collect();
        assert_eq!(
            check(
                &Manager {
                    permissions: &all,
                    ..manager
                },
                user
            ),
            Ok(())
        );
    }
}

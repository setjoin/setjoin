//! Final OOF reservation after schedule and audience selection. Serialize one
//! guard per owner generation with policy updates and enqueue. Start empty only
//! with confirmed empty history. Restore durable fences and usage after loss.
//! Supply trusted MAIL FROM classification and all unfolded fields, including
//! duplicates. Dispatch only on success with the null reverse path and
//! Auto-Submitted marker from `crate::oof_engine::AutoReply`. Never refund an
//! uncertain send. No message content or address is returned or stored.
#![forbid(unsafe_code)]

use crate::mailbox_alias_limit_guard::{MAX_ALIASES, MAX_DOMAINS};
use crate::oof_engine::{Incoming, SenderKind};
pub use crate::oof_external_scope_guard::Binding;
use crate::oof_suppression_ledger::{LedgerError, OofScope, OofSuppressionLedger};
pub use crate::recoverable_items::Hold;
use ring::hmac;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::{
    validate_unfolded_value, MAX_FIELDS, MAX_FIELD_BYTES,
};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.
const MAX_HEADER_BYTES: usize = 64 * 1024;

// System column of admin-identity's private roles::PERM_CLASSES, including
// shared grants. The parity test checks this against the canonical table.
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
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub internal_only: bool,
    /// Complete verified DNS names. Subdomains require their own entry.
    pub internal_domains: &'a [&'a str],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
}

/// Independent server evidence. Preserve known fences even on partial reads.
/// The binding's actor_id is the mailbox owner's user ID.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub compromised: Option<bool>,
    pub revoked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy<'a>>,
    /// Primary and every alias, required for delivery only.
    pub mailbox_addresses: Option<&'a [&'a str]>,
}

pub struct Request<'a> {
    pub binding: Binding,
    pub message: Incoming<'a>,
}

/// Internal only. Return a uniform refusal outside the delivery boundary.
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
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    SelfSend,
    ExternalBlocked,
    Ledger(LedgerError),
}

#[derive(Clone, Copy)]
struct Session {
    actor: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
}

impl Session {
    fn from_user(user: &UserPrincipal) -> Self {
        Self {
            actor: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(
        self,
        tenant: i64,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.actor.1 == Generation(0)
            || self.actor != authority
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize_owner(
        self,
        binding: Binding,
        owner: (ActorId, Generation),
        mailbox: MailboxId,
        direct_owner: bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id, owner)?;
        if !direct_owner
            || mailbox != binding.mailbox_id
            || owner != (binding.actor_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct AdminAccess<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global: bool,
}

impl AdminAccess<'_> {
    fn authorize(self, user: Session, tenant: i64) -> Result<(), Denial> {
        user.require_direct_user(tenant, self.actor)?;
        let [permission] = crate::USERS_CREATE;
        // A second role cannot contribute OU reach to the policy writer.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type DomainPin = CtOutput<Sha256>;

struct Floor {
    internal_only: bool,
    domains: Vec<DomainPin>,
}

pub struct MailboxOofExternalCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Option<Floor>,
    last_now: i64,
    domain_key: hmac::Key,
    senders: OofSuppressionLedger,
}

fn scope(binding: Binding) -> OofScope {
    OofScope {
        mailbox_id: binding.mailbox_id,
        oof_epoch: binding.generation.0,
    }
}

impl MailboxOofExternalCapGuard {
    /// Pin a dedicated random key, sender window and capacity for the entire
    /// binding. Never rotate these on a retry or a policy edit.
    pub fn new(
        binding: Binding,
        key: &[u8; 32],
        window_secs: i64,
        max_senders: usize,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if DomainPin::new((*key).into()) == DomainPin::new([0; 32].into()) {
            return Err(Denial::InvalidPolicy);
        }
        let senders = OofSuppressionLedger::new(scope(binding), key, window_secs, max_senders)
            .map_err(|_| Denial::InvalidPolicy)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: None,
            last_now: 0,
            domain_key: hmac::Key::new(hmac::HMAC_SHA256, key),
            senders,
        })
    }

    /// Clockless. Only matching evidence can set, upgrade or reveal a fence.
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
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// A tenant mailbox administrator may tighten the floor without spending
    /// a sender slot. This operation never grants permission to dispatch.
    pub fn tighten_policy(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(binding, live, now, || {
            AdminAccess {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
                global: !admin.global_permissions().is_empty(),
            }
            .authorize(Session::from_user(user), binding.tenant_id)
        })
    }

    /// Use fresh sealed owner principals and nondecreasing UTC Unix seconds.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, request, now, || {
            Session::from_user(user).authorize_owner(
                request.binding,
                (mailbox.actor(), mailbox.generation()),
                mailbox.mailbox(),
                mailbox.authority().is_owner()
                    && mailbox.impersonator().is_none()
                    && mailbox.agent_grant_id().is_none(),
            )
        })
    }

    fn admit(
        &mut self,
        binding: Binding,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        self.observe(live)?;
        authorize()?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
            || live.compromised != Some(false)
            || live.revoked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let floor = self.intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        // Commit valid restrictions even if this particular sender is blocked.
        // A disjoint/invalid policy cannot advance either clock or expire keys.
        self.held_floor = Some(floor);
        self.last_now = now;
        Ok(())
    }

    fn intersect(&self, policy: Policy<'_>) -> Result<Floor, Denial> {
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_DOMAINS).contains(&policy.internal_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut domains = Vec::new();
        domains
            .try_reserve(policy.internal_domains.len())
            .map_err(|_| Denial::Ledger(LedgerError::AllocationFailed))?;
        for &name in policy.internal_domains {
            let pin = self.domain_pin(name).ok_or(Denial::InvalidPolicy)?;
            if domains.contains(&pin) {
                return Err(Denial::InvalidPolicy);
            }
            domains.push(pin);
        }
        let mut internal_only = policy.internal_only;
        if let Some(held) = &self.held_floor {
            internal_only |= held.internal_only;
            domains.retain(|pin| held.domains.contains(pin));
            if domains.is_empty() {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Floor {
            internal_only,
            domains,
        })
    }

    fn domain_pin(&self, name: &str) -> Option<DomainPin> {
        let host = checked_host(name)?;
        let mut mac = hmac::Context::with_key(&self.domain_key);
        mac.update(b"setjoin/oof/internal-domain/v1\0");
        mac.update(host.as_bytes());
        let bytes: [u8; 32] = mac.sign().as_ref().try_into().ok()?;
        let pin = DomainPin::new(bytes.into());
        (pin != DomainPin::new([0; 32].into())).then_some(pin)
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        request: &Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.admit(request.binding, live, now, authorize)?;
        let floor = self.held_floor.as_ref().ok_or(Denial::InvalidPolicy)?;
        let message = &request.message;
        let invalid = Denial::Ledger(LedgerError::InvalidReversePath);
        let sender = envelope(message.reverse_path).ok_or(invalid)?;
        let (_, domain) = sender.split_once('@').ok_or(invalid)?;
        let pin = self.domain_pin(domain).ok_or(invalid)?;
        // Neither an internal-looking envelope nor directory status alone
        // authorizes the internal reply.
        if message.sender_kind == SenderKind::Internal {
            if !floor.domains.contains(&pin) {
                return Err(Denial::ExternalBlocked);
            }
        } else if floor.internal_only {
            return Err(Denial::ExternalBlocked);
        }
        let addresses = live.mailbox_addresses.ok_or(Denial::Unavailable)?;
        if !(1..=MAX_ALIASES + 1).contains(&addresses.len())
            || addresses.iter().any(|address| !valid_address(address))
        {
            return Err(Denial::Unavailable);
        }
        if addresses.iter().any(|a| a.eq_ignore_ascii_case(sender)) {
            return Err(Denial::SelfSend);
        }
        check_text(message.headers).map_err(Denial::Ledger)?;
        // The ledger checks dot-atoms and all RFC 3834/list fields before
        // reclaiming expired entries. It reserves set and queue space together.
        self.senders
            .reserve(scope(self.binding), now, message)
            .map_err(Denial::Ledger)
    }
}

// Match the ledger's bracket and case handling. It verifies the full address
// before reservation. No header may stand in for a missing MAIL FROM.
fn envelope(path: &str) -> Option<&str> {
    if path.len() > 256 {
        return None;
    }
    let path = path.trim_matches(' ');
    let address = match path.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => path,
    };
    (address.len() <= 254 && address.bytes().all(|b| b.is_ascii_graphic())).then_some(address)
}

fn valid_address(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && checked_host(domain).is_some()
}

// As in mailbox_alias_limit_guard, authz uses the url::Host::parse machinery
// for HTTPS. Exclude every numeric ending before its public-IP exception.
// DNS names only: neither literal nor IPv4-mapped IPv6 syntax is admitted.
fn checked_host(name: &str) -> Option<String> {
    setjoin_http_wire::input::domain(name).ok()?;
    let (_, last) = name.rsplit_once('.')?;
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let mut url = String::new();
    url.try_reserve("https://".len().checked_add(name.len())?)
        .ok()?;
    url.push_str("https://");
    url.push_str(name);
    url.make_ascii_lowercase();
    setjoin_authz::ssrf::valid_url(&url).then_some(url)
}

// Preserve HTAB and ASCII spaces. Keep token boundaries unambiguous for the
// shared ledger, which also rejects duplicate Auto-Submitted fields.
fn check_text(headers: &[(&str, &str)]) -> Result<(), LedgerError> {
    if headers.len() > MAX_FIELDS {
        return Err(LedgerError::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    for &(name, value) in headers {
        let size = name
            .len()
            .checked_add(value.len())
            .filter(|&n| n <= MAX_FIELD_BYTES)
            .ok_or(LedgerError::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(size)
            .ok_or(LedgerError::InvalidHeaders)?;
        let tokens = name.eq_ignore_ascii_case("Precedence")
            || name.eq_ignore_ascii_case("X-Auto-Response-Suppress");
        if validate_unfolded_value(value).is_err()
            || value.chars().any(|c| !c.is_ascii() && c.is_whitespace())
            || (tokens
                && (!value.bytes().any(|b| b.is_ascii_alphanumeric())
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_ \t,;()".contains(&b))))
        {
            return Err(LedgerError::InvalidHeaders);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use crate::oof_suppression_ledger::{MAX_ENTRIES, MAX_TTL_SECS};
    use SenderKind::{Internal, KnownExternal, UnknownExternal};

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_only: false,
        internal_domains: &["example.test", "other.test"],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(41).unwrap(),
            actor_id: ActorId::new(12).unwrap(),
            generation: Generation(3),
        }
    }

    fn session() -> Session {
        let b = binding();
        Session {
            actor: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            compromised: Some(false),
            revoked: Some(false),
            state: Some(State::Active),
            policy: Some(POLICY),
            mailbox_addresses: Some(&["owner@example.test", "alias@example.test"]),
        }
    }

    fn request(path: &str, sender_kind: SenderKind) -> Request<'_> {
        Request {
            binding: binding(),
            message: Incoming {
                reverse_path: path,
                sender_kind,
                headers: &[],
            },
        }
    }

    fn guard() -> MailboxOofExternalCapGuard {
        MailboxOofExternalCapGuard::new(binding(), &[7; 32], 10, 2).unwrap()
    }

    fn owner() -> Result<(), Denial> {
        session().authorize_owner(binding(), session().actor, binding().mailbox_id, true)
    }

    #[test]
    fn rejects_invalid_bootstrap_and_non_owner_sessions() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxOofExternalCapGuard::new(bad, &[7; 32], 1, 1).err(),
                Some(InvalidScope)
            );
        }
        for (key, window, cap) in [
            (0, 1, 1),
            (7, 0, 1),
            (7, MAX_TTL_SECS + 1, 1),
            (7, 1, 0),
            (7, 1, MAX_ENTRIES + 1),
        ] {
            assert_eq!(
                MailboxOofExternalCapGuard::new(b, &[key; 32], window, cap).err(),
                Some(InvalidPolicy)
            );
        }
        let user = session();
        for bad in [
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
                actor: (b.actor_id, Generation(0)),
                ..user
            },
            Session {
                actor: (b.actor_id, Generation(4)),
                ..user
            },
            Session {
                actor: (ActorId::new(13).unwrap(), b.generation),
                ..user
            },
        ] {
            assert_eq!(
                bad.authorize_owner(b, bad.actor, b.mailbox_id, true),
                Err(Forbidden)
            );
        }
        assert_eq!(
            user.authorize_owner(b, user.actor, b.mailbox_id, false),
            Err(Forbidden)
        );
        assert_eq!(
            user.authorize_owner(b, user.actor, MailboxId::new(42).unwrap(), true),
            Err(Forbidden)
        );
    }

    #[test]
    fn scoped_policy_writer_requires_one_role_and_exact_system_permissions() {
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

        fn set(keys: &[&str]) -> BTreeSet<String> {
            keys.iter().map(|s| s.to_string()).collect()
        }
        let user = session();
        let admin = AdminAccess {
            actor: user.actor,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&set(&["system"])),
            permissions: &set(SYSTEM_PERMISSIONS),
            global: false,
        };
        assert_eq!(admin.authorize(user, 7), Ok(()));
        assert_eq!(
            AdminAccess {
                permissions: &set(&crate::USERS_CREATE),
                ..admin
            }
            .authorize(user, 7),
            Ok(())
        );
        for bad in [
            AdminAccess {
                actor: (binding().actor_id, Generation(4)),
                ..admin
            },
            AdminAccess {
                admin_scope: None,
                ..admin
            },
            AdminAccess {
                admin_scope: Some(8),
                ..admin
            },
            AdminAccess {
                unconfined: false,
                ..admin
            },
            AdminAccess { roles: 0, ..admin },
            AdminAccess { roles: 2, ..admin },
            AdminAccess {
                global: true,
                ..admin
            },
            AdminAccess {
                classes: None,
                ..admin
            },
            AdminAccess {
                classes: Some(&set(&["audit"])),
                ..admin
            },
            AdminAccess {
                classes: Some(&set(&["system", "security"])),
                ..admin
            },
            AdminAccess {
                permissions: &set(&["users.read"]),
                ..admin
            },
            AdminAccess {
                permissions: &set(&["users.create", "users.impersonate"]),
                ..admin
            },
            AdminAccess {
                permissions: &set(&["users.create", "security.write"]),
                ..admin
            },
        ] {
            assert_eq!(bad.authorize(user, 7), Err(Forbidden));
        }
    }

    #[test]
    fn foreign_request_or_snapshot_cannot_set_or_reveal_a_fence() {
        let b = binding();
        for wrong in [
            Binding { tenant_id: 8, ..b },
            Binding {
                actor_id: ActorId::new(13).unwrap(),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(42).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut guard = guard();
            let foreign = Request {
                binding: wrong,
                ..request("", Internal)
            };
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..live()
            };
            let held = Snapshot {
                hold: Some(Hold::Discovery),
                ..live()
            };
            let other = Snapshot {
                binding: wrong,
                ..held
            };
            for snapshot in [quarantine, held] {
                assert_eq!(
                    guard.reserve_with(&snapshot, &foreign, 0, || unreachable!()),
                    Err(InvalidScope)
                );
            }
            assert_eq!(guard.observe(&other), Err(InvalidScope));
            assert_eq!(guard.observe(&live()), Ok(()));
            assert_eq!(guard.observe(&held), Err(LegalHold));
            assert_eq!(guard.observe(&other), Err(InvalidScope));
            assert_eq!(
                guard.reserve_with(&live(), &foreign, 0, || unreachable!()),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn clockless_fences_only_upgrade_before_auth_even_on_partial_reads() {
        let mut guard = guard();
        let mut evidence = Snapshot {
            policy: None,
            immutable: None,
            hold: None,
            state: Some(State::Disabled),
            ..live()
        };
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Revoked => evidence.revoked = Some(true),
                Compromised => evidence.compromised = Some(true),
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => evidence.hold = Some(Hold::Litigation),
                _ => {}
            }
            assert_eq!(
                guard.admit(binding(), &evidence, i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&live()), Err(reason));
        }
        assert_eq!(self::guard().observe(&evidence), Err(LegalHold));
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() {
        let mut guard = guard();
        let r = request("", Internal);
        for state in [Some(State::Quarantined), Some(State::Active)] {
            let bad = Snapshot {
                state,
                policy: None,
                mailbox_addresses: None,
                ..live()
            };
            assert_eq!(
                guard.reserve_with(&bad, &r, i64::MAX, || Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        assert_eq!(guard.observe(&quarantine), Ok(()));
        assert_eq!(
            guard.reserve_with(&quarantine, &r, 10, owner),
            Err(Quarantined)
        );
        for partial in [
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                compromised: None,
                ..live()
            },
            Snapshot {
                revoked: None,
                ..live()
            },
            Snapshot {
                state: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.admit(binding(), &partial, 10, owner),
                Err(Unavailable)
            );
        }
        assert!(guard.held_floor.is_none());
        assert_eq!(guard.admit(binding(), &live(), 0, owner), Ok(()));
    }

    #[test]
    fn disjoint_intersection_never_poisons_floor_clock_or_sender_history() {
        let mut guard = guard();
        let a = request("a@example.test", Internal);
        let b = request("b@example.test", Internal);
        assert_eq!(guard.reserve_with(&live(), &a, 1, owner), Ok(()));
        let narrower = Snapshot {
            policy: Some(Policy {
                internal_domains: &["example.test", "new.test"],
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(guard.admit(binding(), &narrower, 1, owner), Ok(()));
        // Each of the preceding snapshots overlaps this proposal, but
        // their held intersection contains only example.test.
        let disjoint = Snapshot {
            policy: Some(Policy {
                internal_only: true,
                internal_domains: &["other.test", "new.test"],
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard.reserve_with(&disjoint, &a, 100, owner),
            Err(InvalidPolicy)
        );
        assert_eq!(guard.last_now, 1);
        assert_eq!(
            guard.reserve_with(&live(), &request("b@other.test", Internal), 2, owner),
            Err(ExternalBlocked)
        );
        assert_eq!(
            guard.reserve_with(&live(), &a, 2, owner),
            Err(Ledger(LedgerError::AlreadyReplied))
        );
        assert_eq!(guard.reserve_with(&live(), &b, 2, owner), Ok(()));
        assert_eq!(
            guard.reserve_with(&live(), &request("c@new.test", KnownExternal), 11, owner),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_times_do_not_pin_restrictions_or_advance_clock() {
        let mut guard = guard();
        let strict = Policy {
            internal_only: true,
            internal_domains: &["other.test"],
            ..POLICY
        };
        for time in [-1, i64::MAX, MAX_TIME + 1] {
            assert_eq!(
                guard.admit(
                    binding(),
                    &Snapshot {
                        policy: Some(strict),
                        ..live()
                    },
                    time,
                    owner
                ),
                Err(InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..strict
            }),
            Some(Policy {
                internal_domains: &[],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["example.test", "EXAMPLE.TEST"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["example.test", "bad..test"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["example.test"; MAX_DOMAINS + 1],
                ..strict
            }),
        ] {
            assert_eq!(
                guard.admit(binding(), &Snapshot { policy, ..live() }, 100, owner),
                Err(InvalidPolicy)
            );
        }
        assert!(guard.held_floor.is_none());
        assert_eq!(
            guard.reserve_with(
                &live(),
                &request("a@external.test", UnknownExternal),
                0,
                owner
            ),
            Ok(())
        );
    }

    #[test]
    fn internal_requires_both_directory_and_exact_held_domain_even_after_relaxation() {
        let mut guard = guard();
        let tight = Snapshot {
            policy: Some(Policy {
                internal_only: true,
                internal_domains: &["EXAMPLE.test", "new.test"],
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(guard.admit(binding(), &live(), 0, owner), Ok(()));
        let external = request("a@other.test", KnownExternal);
        assert_eq!(
            guard.reserve_with(&tight, &external, 1, owner),
            Err(ExternalBlocked)
        );
        for r in [
            external,
            request("a@example.test", UnknownExternal),
            request("a@other.test", Internal),
            request("a@new.test", Internal),
            request("a@sub.example.test", Internal),
            request("a@notexample.test", Internal),
        ] {
            assert_eq!(
                guard.reserve_with(&live(), &r, 1, owner),
                Err(ExternalBlocked)
            );
        }
        assert_eq!(
            guard.reserve_with(&live(), &request("A@EXAMPLE.TEST", Internal), 1, owner),
            Ok(())
        );
    }

    #[test]
    fn only_manual_mail_can_spend_a_slot_and_errors_carry_no_content() {
        let mut guard = guard();
        let mut r = request("a@example.test", Internal);
        for (field, reason) in [
            (
                ("auto-submitted", "auto-generated"),
                LedgerError::AutoSubmitted,
            ),
            (
                ("Auto-Submitted", "auto-replied"),
                LedgerError::AutoSubmitted,
            ),
            (
                ("Auto-Submitted", "no, auto-replied"),
                LedgerError::AutoSubmitted,
            ),
            (("Auto-Submitted", ""), LedgerError::AutoSubmitted),
            (("Precedence", "normal, BuLk"), LedgerError::MailingList),
            (("pReCeDence", "(LIST)"), LedgerError::MailingList),
            (("List-Id", "private"), LedgerError::MailingList),
            (
                ("X-Auto-Response-Suppress", "OOF"),
                LedgerError::ResponseSuppressed,
            ),
        ] {
            let headers = [("Subject", "private"), field];
            let mut attempt = request("a@example.test", Internal);
            attempt.message.headers = &headers;
            assert_eq!(
                guard.reserve_with(&live(), &attempt, 0, owner),
                Err(Ledger(reason))
            );
        }
        r.message.headers = &[("Auto-Submitted", "no"), ("AUTO-SUBMITTED", "NO")];
        let error = guard.reserve_with(&live(), &r, 0, owner).unwrap_err();
        assert_eq!(format!("{error:?}"), "Ledger(AutoSubmitted)");
        r.message.headers = &[("Auto-Submitted", "\tNo ; x=y"), ("Precedence", "normal")];
        assert_eq!(guard.reserve_with(&live(), &r, 0, owner), Ok(()));
    }

    #[test]
    fn invisible_text_and_oversize_inputs_are_refused() {
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2007}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("a{c}b");
            assert_eq!(
                check_text(&[("Subject", &value)]),
                Err(LedgerError::InvalidHeaders)
            );
            assert!(checked_host(&format!("{value}.test")).is_none());
        }
        assert_eq!(
            check_text(&[("A", ""); MAX_FIELDS + 1]),
            Err(LedgerError::InvalidHeaders)
        );
        let value = "a".repeat(MAX_FIELD_BYTES);
        assert_eq!(
            check_text(&[("A", &value)]),
            Err(LedgerError::InvalidHeaders)
        );
        let block = "a".repeat(MAX_FIELD_BYTES - 1);
        assert_eq!(
            check_text(&[("A", block.as_str()); 5]),
            Err(LedgerError::InvalidHeaders)
        );
    }

    #[test]
    fn no_header_fallback_ip_literal_or_self_reply() {
        let mut guard = guard();
        for path in [
            "",
            "<>",
            " < > ",
            "a..b@example.test",
            "a@xn--.test",
            "a@8.8.8.8",
            "a@0x8.0x8",
            "a@[::ffff:8.8.8.8]",
            "a@bad..test",
            "a@bad.test\r\n",
            &"a".repeat(257),
        ] {
            let mut r = request(path, UnknownExternal);
            r.message.headers = &[("From", "b@example.test"), ("Reply-To", "c@example.test")];
            assert_eq!(
                guard.reserve_with(&live(), &r, 0, owner),
                Err(Ledger(LedgerError::InvalidReversePath))
            );
        }
        let alias = request(" <ALIAS@EXAMPLE.TEST> ", Internal);
        assert_eq!(guard.reserve_with(&live(), &alias, 0, owner), Err(SelfSend));
        for inventory in [None, Some([].as_slice()), Some(["bad"].as_slice())] {
            assert_eq!(
                guard.reserve_with(
                    &Snapshot {
                        mailbox_addresses: inventory,
                        ..live()
                    },
                    &alias,
                    0,
                    owner
                ),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn windows_are_per_sender_and_retries_neither_refresh_nor_evict() {
        let mut guard = guard();
        let a = request("a@example.test", Internal);
        let b = request("b@external.test", KnownExternal);
        let c = request("c@external.test", UnknownExternal);
        let duplicate = Err(Ledger(LedgerError::AlreadyReplied));
        assert_eq!(guard.reserve_with(&live(), &a, 0, owner), Ok(()));
        assert_eq!(guard.reserve_with(&live(), &b, 3, owner), Ok(()));
        assert_eq!(
            guard.reserve_with(&live(), &c, 4, owner),
            Err(Ledger(LedgerError::CapacityReached))
        );
        assert_eq!(
            guard.reserve_with(&live(), &request("<A@EXAMPLE.TEST>", Internal), 9, owner),
            duplicate
        );
        assert_eq!(guard.reserve_with(&live(), &c, 10, owner), Ok(()));
        assert_eq!(guard.reserve_with(&live(), &b, 12, owner), duplicate);
        assert_eq!(guard.reserve_with(&live(), &b, 13, owner), Ok(()));
        assert_eq!(guard.reserve_with(&live(), &c, 12, owner), Err(InvalidTime));
        assert_eq!(guard.reserve_with(&live(), &c, 20, owner), Ok(()));
    }
}
